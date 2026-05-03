CC 				= clang
CC_FUZZ       	= afl-clang-fast
CXX_FUZZ      	= afl-clang-fast++
CFLAGS_ASAN 	= -fsanitize=address,undefined
CXXFLAGS_ASAN 	= -fsanitize=address,undefined

LIB_NAME = lib
LIB_REPO = https://github.com/stevenagy/cgltf

DEPS = -I $(PWD)/$(LIB_NAME)/include \
	   -I $(PWD)/$(LIB_NAME)/ \
	   -L $(PWD)/$(LIB_NAME)/

DEPS_DYN = -lcgltf  
DEPS_STC = -l:libcgltf.a
DEPS_LDD = $(PWD)/$(LIB_NAME)/

TARGET_SO = $(PWD)/$(LIB_NAME)/libcgltf.so

LIBASAN := $(shell clang -print-file-name=libasan.so)

#------------------------------------------------------------------------
lib: # build for harness generation.
	rm -rf $(LIB_NAME)
	git clone $(LIB_REPO) $(LIB_NAME)
	cd $(LIB_NAME) && \
	make CC=$(CC)
	strip $(TARGET_SO)

lib_fuzz: # Build for fuzzing. Static linking and afl instrumentation
	rm -rf $(LIB_NAME)_fuzz
	git clone $(LIB_REPO) $(LIB_NAME)_fuzz
	cd $(LIB_NAME)_fuzz && \
	make CC=$(CC_FUZZ)

run_mx: # Use Multiplier to index the library
	mx-index --db $(PWD)/$(LIB_NAME).db --target $(PWD)/$(LIB_NAME)_plain/compile_commands.json --workspace $(PWD)/mx

#------------------------------------------------------------------------
all: lib lib_fuzz run_mx
	
#------------------------------------------------------------------------

harness: # make command used to make the harness during generation
	$(CC) -o $(OUT)/harness.out $(OUT)/harness.c $(TARGET_SO) \
		-Wl,-rpath,$(DEPS_LDD) -I.

showmap_fasan:
	AFL_PRELOAD=$(LIBASAN) \
	AFL_INST_LIBS=1 \
	AFL_USE_FASAN=1 \
	AFL_FRIDA_INST_RANGES=harness.out,libcgltf.so \
	AFL_DEBUG_CHILD=1 \
	afl-showmap -O -o $(OUT)/tempfile -m none \
		-- $(OUT)/harness.out $(SEED)

harness_fuzz: # compile a harness specifically for fuzzing. Pass the harness number using make harness_fuzz HARNESS_NUMBER=x
	@ls bin || mkdir bin 
	$(eval LIB_NAME=lib_fuzz) \
	$(CC_FUZZ) -o bin/ogharn$(HARNESS_NUMBER)\_fuzz $(OUT)/final-harnesses/src/harness$(HARNESS_NUMBER):*.c -static $(DEPS) $(DEPS_STC) ;

clean:
	rm -rf bin mx lib.db-*

clean_lib:
	rm -rf $(LIB_NAME)* 