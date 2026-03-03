class Function:
    def __init__(self, name, mult_args, mult_ret, category="processing"):
        self.name = name
        self.category = category
        self.mult_args = mult_args
        self.mult_ret = mult_ret
        self.dependencies = []
        self.reverseDependencies = []
        self.ret_status_check = "no-check", None
        self.potential_arguments = [set() for i in range(0, len(self.mult_args))]
        self.fuzz_args = dict()

    def addDependency(self, dependency):
        self.dependencies.append(dependency)

    def addReverseDependency(self, dependency):
        self.reverseDependencies.append(dependency)

    def __str__(self):
        retstring = self.name + "\nDependencies:\n"
        for dep in self.dependencies:
            retstring += str(dep) + "\n"
        return retstring[:-1]
