CC_FUZZ       	= afl-clang-fast
CXX_FUZZ      	= afl-clang-fast++
CFLAGS_ASAN 	= -fsanitize=address,undefined 
CXXFLAGS_ASAN 	= -fsanitize=address,undefined 
#------------------------------------------------------------------------
LIB_NAME = lib
LIB_REPO = https://github.com/DaveGamble/cJSON.git

DEPS = -I $(PWD)/$(LIB_NAME)/ \
	   -L $(PWD)/$(LIB_NAME)/ 
	   
DEPS_DYN = -lcjson
DEPS_LDD = $(PWD)/$(LIB_NAME)/

DEPS_STC = -l:libcjson.a
TARGET_SO = $(PWD)/$(LIB_NAME)/libcjson.so.1.7.18

#------------------------------------------------------------------------
lib: # build for harness generation. Dynamic linking, asan, and afl instrumentation
	rm -rf $(LIB_NAME)
	git clone $(LIB_REPO) $(LIB_NAME) 
	cd $(LIB_NAME) && \
	git checkout 12c4bf1986c288950a3d06da757109a6aa1ece38 && \
	cmake . \
	-DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON && \
	make all -j12

lib_fuzz: # Build for fuzzing. Static linking and afl instrumentation
	rm -rf $(LIB_NAME)_fuzz
	git clone $(LIB_REPO) $(LIB_NAME)_fuzz
	cd $(LIB_NAME)_fuzz && \
	git checkout 12c4bf1986c288950a3d06da757109a6aa1ece38 && \
	cmake . \
	-DCMAKE_C_COMPILER=$(CC_FUZZ) -DCMAKE_CXX_COMPILER=$(CXX_FUZZ) -DBUILD_SHARED_LIBS=Off && \
	make all -j12


run_mx:# Use Multiplier to index the library
	mx-index --db $(PWD)/$(LIB_NAME).db --target $(PWD)/$(LIB_NAME)/compile_commands.json --workspace $(PWD)/mx

#------------------------------------------------------------------------
all: lib lib_fuzz run_mx
	
#------------------------------------------------------------------------

harness: # make command used to make the harness during generation
	# 1. Create the symlink inside the fully-writable $(OUT) directory
	ln -sf $(TARGET_SO) $(OUT)/libcjson.so.1
	# 2. Compile, and tell the binary to look in $(OUT) for the symlink at runtime!
	gcc -o $(OUT)/harness.out $(OUT)/harness.c $(TARGET_SO) \
		-Wl,-rpath,$(OUT) -I. \

showmap: # command used to get coverage information about library under test
	LD_LIBRARY_PATH=$(OUT) afl-showmap -q -O -o $(OUT)/tempfile -- $(OUT)/harness.out $(SEED)

harness_fuzz: # compile a harness specifically for fuzzing. Pass the harness number using make harness_fuzz HARNESS_NUMBER=x
	@ls bin || mkdir bin 
	$(eval LIB_NAME=lib_fuzz) \
	$(CC_FUZZ) -o bin/ogharn$(HARNESS_NUMBER)\_fuzz $(OUT)/final-harnesses/src/harness$(HARNESS_NUMBER):*.c -static $(DEPS) $(DEPS_STC) ;

clean:
	rm -rf bin mx lib.db-*

clean_lib:
	rm -rf $(LIB_NAME)* 