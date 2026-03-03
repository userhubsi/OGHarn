# Binary Port of OGHarn

## TODO

* We use Ghydra v2.2.0-rc3 as backend. However we use the client from source. This might lead to discrepancies.
* Possibly, by default check the decompile parameter ID

## Files

### ogharn.py

```python
    # Index Processing
    index = process_mx.Index_Target_Header(
        args.mxdb, args.headers[0], args.recurse_headers
    )
    function_list, macros, enums, fps, aliases = index.extractArtifacts()

    # Check Compatibility of Functions
    compatibility = engine.CheckCompatibility(
        index.index, aliases, enums, args.target_func, track_params, allow_consts
    )
    functions = engine.APIfunctions()
    compatibility.process_functions(functions, function_list, blacklist)
    compatibility.checkrets(functions.getAllFunctions())

    # Build Dependencies between Functions
    dependencies = engine.BuildDependencies(functions, compatibility)
    dependencies.buildDependencies()

    # Build Compiler
    compiler = engine.CompileHarness(
        input_dir,
        output_dir,
        functions,
        enums,
        includes,
        read_from_buffer,
        debug,
        compatibility,
        allow_stderr,
        args.target_func,
        args.execute_both,
        allow_lincov,
        add_define_to_harness,
    )
    argBuilder = harness_builder.Harness_Builder(
        functions,
        enums,
        macros,
        fps,
        compatibility,
        compiler,
        args.target_func,
        arg_keys,
        args.fast_mode,
        allow_complex_aux_sequences,
    )

    # Generate Init Sequences
    init_sequences = [engine.Sequence()]
    if not len(preamble_seq):
        for init_seq in functions.initFunctions():
            emptySeq = engine.Sequence()
            currSeq = argBuilder.buildInitFunction(deepcopy(emptySeq), init_seq, set())
            for s in currSeq:
                init_sequences.append(s)

    # Begin Harness-Generation
    if args.target_func:
        begin_harnessing_target( argBuilder, functions, compiler, init_sequences, args.target_func)
    else:
        begin_harnessing(argBuilder, functions, compiler, init_sequences)

```

#### Changelog

* add logger
* Added ghidra-file as argument
* Added optional connector arguments to interface with connector.Connector
* Add kwargs for Connector
* replace process_mx.Index_Target_Header with connector.Connector
* pass connector.Connector instead of index.index to engine.CheckCompatibility

### engine.py

#### TODOs

* CheckCompatibility must correctly use connector instead of index.index.
* CompileHarness must get receive the filepath of the library binary for correct linking. Therefore, likely some logic like finding header files in the input dir or just using header files in general must be replaced.
