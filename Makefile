EXE = lache_mon_android
IMGUI_DIR = imgui
SRC_DIR = src

SOURCES = $(addprefix $(SRC_DIR)/, main.cpp adb.cpp association.cpp conseils_espion.cpp catalogue_apps.cpp analyse.cpp rapport_analyse.cpp outils.cpp securite.cpp uad.cpp alternatives.cpp decouverte.cpp rapport.cpp usb.cpp empreinte.cpp acquisition.cpp \
	identification.cpp traces_android.cpp chronologie.cpp collecte.cpp dossier_preuve.cpp \
	rapport_complet.cpp horodatage.cpp generation.cpp modeles_telephone.cpp tuto.cpp \
	langue.cpp traductions.cpp config.cpp) \
	$(IMGUI_DIR)/imgui.cpp $(IMGUI_DIR)/imgui_draw.cpp \
	$(IMGUI_DIR)/imgui_tables.cpp $(IMGUI_DIR)/imgui_widgets.cpp \
	$(IMGUI_DIR)/backends/imgui_impl_sdl2.cpp \
	$(IMGUI_DIR)/backends/imgui_impl_opengl3.cpp \
	$(IMGUI_DIR)/misc/cpp/imgui_stdlib.cpp

CXXFLAGS = -std=c++17 -Wall -I$(IMGUI_DIR) -I$(IMGUI_DIR)/backends -I$(IMGUI_DIR)/misc/cpp `sdl2-config --cflags`
LIBS = -lGL -ldl -pthread -lcrypto -lSDL2_image `sdl2-config --libs`

$(EXE): $(SOURCES) $(addprefix $(SRC_DIR)/, adb.h association.h conseils_espion.h catalogue_apps.h analyse.h rapport_analyse.h outils.h securite.h uad.h alternatives.h decouverte.h rapport.h usb.h json.h empreinte.h acquisition.h \
	 identification.h traces_android.h chronologie.h collecte.h dossier_preuve.h rapport_complet.h horodatage.h generation.h version.h modeles_telephone.h tuto.h langue.h config.h)
	$(CXX) $(CXXFLAGS) -o $@ $(SOURCES) $(LIBS)

TESTS = tests/test_usb tests/test_association tests/test_conseils_espion tests/test_acquisition \
	tests/test_identification tests/test_traces tests/test_chronologie tests/test_dossier_preuve \
	tests/test_rapport tests/test_rapport_complet tests/test_horodatage \
	tests/test_json tests/test_modeles tests/test_securite tests/test_tuto tests/test_debug tests/test_outils \
	tests/test_config tests/test_traductions

# Traduction (tr), utilisée par presque tous les modules
LANGUE = $(addprefix $(SRC_DIR)/, langue.cpp traductions.cpp)

# Modules du rapport complet (sans interface), utilisés par plusieurs tests
COLLECTE = $(addprefix $(SRC_DIR)/, collecte.cpp acquisition.cpp identification.cpp traces_android.cpp securite.cpp empreinte.cpp outils.cpp)

clean:
	rm -f $(EXE) $(TESTS)

# Tests sans téléphone ni interface : make test
test: tests/*.cpp tests/outils_test.h $(SRC_DIR)/*.cpp $(SRC_DIR)/*.h
	$(CXX) -std=c++17 -Wall -o tests/test_usb tests/test_usb.cpp $(SRC_DIR)/usb.cpp $(SRC_DIR)/outils.cpp -pthread $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_association tests/test_association.cpp $(SRC_DIR)/association.cpp $(SRC_DIR)/decouverte.cpp $(SRC_DIR)/outils.cpp -pthread $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_conseils_espion tests/test_conseils_espion.cpp $(SRC_DIR)/conseils_espion.cpp $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_acquisition tests/test_acquisition.cpp $(SRC_DIR)/acquisition.cpp $(SRC_DIR)/empreinte.cpp $(SRC_DIR)/outils.cpp -pthread -lcrypto $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_identification tests/test_identification.cpp $(SRC_DIR)/identification.cpp $(SRC_DIR)/outils.cpp -pthread $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_traces tests/test_traces.cpp $(SRC_DIR)/traces_android.cpp $(SRC_DIR)/outils.cpp -pthread $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_chronologie tests/test_chronologie.cpp $(SRC_DIR)/chronologie.cpp $(COLLECTE) -pthread -lcrypto $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_dossier_preuve tests/test_dossier_preuve.cpp $(SRC_DIR)/dossier_preuve.cpp $(COLLECTE) -pthread -lcrypto $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_rapport tests/test_rapport.cpp $(SRC_DIR)/rapport.cpp $(SRC_DIR)/outils.cpp -pthread $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_rapport_complet tests/test_rapport_complet.cpp $(SRC_DIR)/rapport_complet.cpp $(SRC_DIR)/rapport.cpp $(SRC_DIR)/chronologie.cpp $(SRC_DIR)/dossier_preuve.cpp $(COLLECTE) -pthread -lcrypto $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_horodatage tests/test_horodatage.cpp $(SRC_DIR)/horodatage.cpp $(SRC_DIR)/empreinte.cpp $(SRC_DIR)/outils.cpp -pthread -lcrypto $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_json tests/test_json.cpp $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_modeles tests/test_modeles.cpp $(SRC_DIR)/modeles_telephone.cpp $(SRC_DIR)/outils.cpp -pthread $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_securite tests/test_securite.cpp $(SRC_DIR)/securite.cpp $(SRC_DIR)/empreinte.cpp $(SRC_DIR)/outils.cpp -pthread -lcrypto $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_tuto tests/test_tuto.cpp $(SRC_DIR)/tuto.cpp $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_debug tests/test_debug.cpp $(SRC_DIR)/outils.cpp -pthread $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_outils tests/test_outils.cpp $(SRC_DIR)/outils.cpp -pthread $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_config tests/test_config.cpp $(SRC_DIR)/config.cpp $(SRC_DIR)/outils.cpp -pthread $(LANGUE)
	$(CXX) -std=c++17 -Wall -o tests/test_traductions tests/test_traductions.cpp $(LANGUE)
	@for t in $(TESTS); do echo "./$$t"; ./$$t || exit 1; done

.PHONY: clean test
