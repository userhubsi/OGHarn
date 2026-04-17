CC_FUZZ       	= gcc
CXX_FUZZ      	= afl-clang-fast++
CFLAGS_ASAN 	= -fsanitize=address,undefined
CXXFLAGS_ASAN 	= -fsanitize=address,undefined

LIB_NAME = lib_clean
LIB_REPO = https://github.com/c-ares/c-ares.git

DEPS = -I $(PWD)/$(LIB_NAME)/include \
	   -I $(PWD)/$(LIB_NAME)/ \
	   -L $(PWD)/$(LIB_NAME)/lib/ 

DEPS_DYN = -lcares
DEPS_STC = -l:libcares_static.a
DEPS_LDD = $(PWD)/$(LIB_NAME)/lib/

TARGET_SO = $(PWD)/$(LIB_NAME)/lib/libcares.so.2.19.2
#------------------------------------------------------------------------
build-analysis:
	rm -rf $(LIB_NAME)_clean
	git clone $(LIB_REPO) $(LIB_NAME)_clean
	cd $(LIB_NAME)_clean && \
	git checkout a8c091750d4db206ead3555b9a18e238525d7ca8 && \
	cmake . \
	-DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++ \
	-DCMAKE_EXPORT_COMPILE_COMMANDS=ON && \
	make all -j12

lib: # build for harness generation. Dynamic linking, asan, and afl instrumentation
	export AFL_USE_ASAN=1
	export AFL_USE_UBSAN=1
	rm -rf $(LIB_NAME)
	git clone $(LIB_REPO) $(LIB_NAME)
	cd $(LIB_NAME) && \
	git checkout a8c091750d4db206ead3555b9a18e238525d7ca8 && \
	cmake . \
	-DCMAKE_C_COMPILER=$(CC_FUZZ) -DCMAKE_CXX_COMPILER=$(CXX_FUZZ) -DCMAKE_EXPORT_COMPILE_COMMANDS=ON && \
	make all -j12

lib_fuzz: # build for fuzzing. Static linking with afl instrumentation
	rm -rf $(LIB_NAME)_fuzz
	git clone $(LIB_REPO) $(LIB_NAME)_fuzz
	cd $(LIB_NAME)_fuzz && \
	git checkout a8c091750d4db206ead3555b9a18e238525d7ca8 && \
	cmake . \
	-DCMAKE_C_COMPILER=$(CC_FUZZ) -DCMAKE_CXX_COMPILER=$(CXX_FUZZ) -DCARES_STATIC=On && \
	make all -j12

run_mx:# Use Multiplier to index the library
	mx-index --db $(PWD)/$(LIB_NAME).db --target $(PWD)/$(LIB_NAME)/compile_commands.json --workspace $(PWD)/mx

#------------------------------------------------------------------------
all: lib lib_fuzz run_mx

#------------------------------------------------------------------------

harness: # make command used to make the harness during generation
	gcc -o $(OUT)/harness.out $(OUT)/harness.c $(TARGET_SO) \
		-Wl,-rpath,$(DEPS_LDD) -I. \

showmap: # command used to get coverage information about library under test
	LD_LIBRARY_PATH=$(DEPS_LDD) afl-showmap -q -O -o $(OUT)/tempfile -- $(OUT)/harness.out $(SEED)

showmap_qasan:
	AFL_PRELOAD=$(shell gcc -print-file-name=libasan.so) AFL_USE_FASAN=1 LD_LIBRARY_PATH=$(DEPS_LDD) afl-showmap -q -O -o $(OUT)/tempfile -- $(OUT)/harness.out $(SEED)

harness_fuzz: # compile a harness specifically for fuzzing. Pass the harness number using make harness_fuzz HARNESS_NUMBER=x
	@ls bin || mkdir bin 
	$(eval LIB_NAME=lib_fuzz) \
	$(CC_FUZZ) -o bin/ogharn$(HARNESS_NUMBER)\_fuzz $(OUT)/final-harnesses/src/harness$(HARNESS_NUMBER):*.c -static $(DEPS) $(DEPS_STC) ;

clean:
	rm -rf bin mx lib.db-*

clean_lib:
	rm -rf $(LIB_NAME)* 