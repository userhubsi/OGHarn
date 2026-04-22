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
	-DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_EXPORT_COMPILE_COMMANDS=ON && \
	make all -j12
	strip $(TARGET_SO)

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
	$(CC_FUZZ) -o $(OUT)/harness.out $(OUT)/harness.c $(TARGET_SO) \
		-Wl,-rpath,$(DEPS_LDD) -I.

# Measure coverage using AFL++ Frida mode.
# -O activates Frida mode in afl-showmap.
# AFL_FRIDA_INST_LIBS=1 tells Frida to instrument loaded shared libraries
# (i.e. libcjson.so), not just the main harness binary. Without this, only
# harness wrapper edges are measured, not the library internals.
showmap:
	AFL_INST_LIBS=1 \
	AFL_FRIDA_INST_RANGES=harness.out,libcjson.so.1.7.18 \
	afl-showmap -q -O -o $(OUT)/tempfile \
		-- $(OUT)/harness.out $(SEED)

# Same as showmap but with FASAN for heap sanitizer coverage.
# AFL_PRELOAD injects libasan.so at runtime to catch heap errors in the
# uninstrumented library. AFL_USE_FASAN=1 is intentionally omitted —
# it conflicts with manual AFL_PRELOAD and causes crashes.
# Assuming ldd showed libcjson.so.1
showmap_fasan:
	AFL_PRELOAD=$(shell gcc -print-file-name=libasan.so) \
	AFL_USE_FASAN=1 \
	AFL_FRIDA_INST_RANGES=harness.out,libcjson.so.1.7.18 \
	afl-showmap -q -O -o $(OUT)/tempfile \
		-- $(OUT)/harness.out $(SEED)

harness_fuzz: # compile a harness specifically for fuzzing. Pass the harness number using make harness_fuzz HARNESS_NUMBER=x
	@ls bin || mkdir bin 
	$(eval LIB_NAME=lib_fuzz) \
	$(CC_FUZZ) -o bin/ogharn$(HARNESS_NUMBER)\_fuzz $(OUT)/final-harnesses/src/harness$(HARNESS_NUMBER):*.c -static $(DEPS) $(DEPS_STC) ;

clean:
	rm -rf bin mx lib.db-*

clean_lib:
	rm -rf $(LIB_NAME)*