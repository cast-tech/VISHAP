/*
 * Repo: cmake
 * Commit: d9c600c504408c79393b9f5b4e334cecca30e67a
 * CVE: none
 * Original file: Source/cmGlobalGenerator.cxx
 * Original function: cmGlobalGenerator::cmGlobalGenerator() (constructor)
 *
 * Bug: FirstTimeProgress was never assigned in the constructor body. Every
 * other tracked flag/pointer was explicitly initialized, but this float
 * was missed; --find-package mode reads and compares against it before
 * any normal generation pass would have set it.
 */

struct GlobalGeneratorLike
{
  void* TryCompileOuterMakefile;
  bool ConfigureDoneCMP0026AndCMP0024;
  float FirstTimeProgress; /* no default member initializer */

  /* --- BEFORE (vulnerable) snippet begins --- */
  GlobalGeneratorLike()
  {
    this->TryCompileOuterMakefile = nullptr;

    this->ConfigureDoneCMP0026AndCMP0024 = false;
    /* this->FirstTimeProgress is never assigned here */
  }
  /* --- BEFORE (vulnerable) snippet ends --- */

  bool IsFirstProgressReport() const
  {
    /* Real --find-package mode logic compares against FirstTimeProgress
       before a normal generation pass would ever have set it. */
    return this->FirstTimeProgress == 0.0f;
  }
};

int reproduce_bug(void)
{
  GlobalGeneratorLike gg; /* gg.FirstTimeProgress is indeterminate */
  bool isFirst = gg.IsFirstProgressReport(); /* reads uninitialized float */
  return isFirst ? 0 : 1;
}
