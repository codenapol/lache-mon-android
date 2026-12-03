EXE = lache_mon_android
IMGUI_DIR = imgui

SOURCES = main.cpp adb.cpp association.cpp conseils_espion.cpp catalogue_apps.cpp analyse.cpp rapport_analyse.cpp outils.cpp securite.cpp uad.cpp alternatives.cpp decouverte.cpp rapport.cpp usb.cpp empreinte.cpp acquisition.cpp \
	identification.cpp traces_android.cpp chronologie.cpp collecte.cpp dossier_preuve.cpp \
	rapport_complet.cpp horodatage.cpp generation.cpp modeles_telephone.cpp tuto.cpp \
	$(IMGUI_DIR)/imgui.cpp $(IMGUI_DIR)/imgui_draw.cpp \
	$(IMGUI_DIR)/imgui_tables.cpp $(IMGUI_DIR)/imgui_widgets.cpp \
	$(IMGUI_DIR)/backends/imgui_impl_sdl2.cpp \
	$(IMGUI_DIR)/backends/imgui_impl_opengl3.cpp \
	$(IMGUI_DIR)/misc/cpp/imgui_stdlib.cpp

CXXFLAGS = -std=c++17 -Wall -I$(IMGUI_DIR) -I$(IMGUI_DIR)/backends -I$(IMGUI_DIR)/misc/cpp `sdl2-config --cflags`
LIBS = -lGL -ldl -pthread -lcrypto -lSDL2_image `sdl2-config --libs`

$(EXE): $(SOURCES) adb.h association.h conseils_espion.h catalogue_apps.h analyse.h rapport_analyse.h outils.h securite.h uad.h alternatives.h decouverte.h rapport.h usb.h json.h empreinte.h acquisition.h \
	 identification.h traces_android.h chronologie.h collecte.h dossier_preuve.h rapport_complet.h horodatage.h generation.h version.h modeles_telephone.h tuto.h
	$(CXX) $(CXXFLAGS) -o $@ $(SOURCES) $(LIBS)

TESTS = tests/test_usb tests/test_association tests/test_conseils_espion tests/test_acquisition \
	tests/test_identification tests/test_traces tests/test_chronologie tests/test_dossier_preuve \
	tests/test_rapport tests/test_rapport_complet tests/test_horodatage \
	tests/test_json tests/test_modeles tests/test_securite tests/test_tuto tests/test_debug

# Modules du rapport complet (sans interface), utilisés par plusieurs tests
COLLECTE = collecte.cpp acquisition.cpp identification.cpp traces_android.cpp securite.cpp empreinte.cpp outils.cpp

clean:
	rm -f $(EXE) $(TESTS)

# Tests sans téléphone ni interface : make test
test: tests/*.cpp tests/outils_test.h *.cpp *.h
	$(CXX) -std=c++17 -Wall -o tests/test_usb tests/test_usb.cpp usb.cpp outils.cpp -pthread
	$(CXX) -std=c++17 -Wall -o tests/test_association tests/test_association.cpp association.cpp decouverte.cpp outils.cpp -pthread
	$(CXX) -std=c++17 -Wall -o tests/test_conseils_espion tests/test_conseils_espion.cpp conseils_espion.cpp
	$(CXX) -std=c++17 -Wall -o tests/test_acquisition tests/test_acquisition.cpp acquisition.cpp empreinte.cpp outils.cpp -pthread -lcrypto
	$(CXX) -std=c++17 -Wall -o tests/test_identification tests/test_identification.cpp identification.cpp outils.cpp -pthread
	$(CXX) -std=c++17 -Wall -o tests/test_traces tests/test_traces.cpp traces_android.cpp outils.cpp -pthread
	$(CXX) -std=c++17 -Wall -o tests/test_chronologie tests/test_chronologie.cpp chronologie.cpp $(COLLECTE) -pthread -lcrypto
	$(CXX) -std=c++17 -Wall -o tests/test_dossier_preuve tests/test_dossier_preuve.cpp dossier_preuve.cpp $(COLLECTE) -pthread -lcrypto
	$(CXX) -std=c++17 -Wall -o tests/test_rapport tests/test_rapport.cpp rapport.cpp outils.cpp -pthread
	$(CXX) -std=c++17 -Wall -o tests/test_rapport_complet tests/test_rapport_complet.cpp rapport_complet.cpp rapport.cpp chronologie.cpp dossier_preuve.cpp $(COLLECTE) -pthread -lcrypto
	$(CXX) -std=c++17 -Wall -o tests/test_horodatage tests/test_horodatage.cpp horodatage.cpp empreinte.cpp outils.cpp -pthread -lcrypto
	$(CXX) -std=c++17 -Wall -o tests/test_json tests/test_json.cpp
	$(CXX) -std=c++17 -Wall -o tests/test_modeles tests/test_modeles.cpp modeles_telephone.cpp outils.cpp -pthread
	$(CXX) -std=c++17 -Wall -o tests/test_securite tests/test_securite.cpp securite.cpp empreinte.cpp outils.cpp -pthread -lcrypto
	$(CXX) -std=c++17 -Wall -o tests/test_tuto tests/test_tuto.cpp tuto.cpp
	$(CXX) -std=c++17 -Wall -o tests/test_debug tests/test_debug.cpp outils.cpp -pthread
	@for t in $(TESTS); do echo "./$$t"; ./$$t || exit 1; done

.PHONY: clean test
