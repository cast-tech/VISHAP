/*
 * Repo: cmake
 * Commit: 1304fb4027dbaeb47e3eafc3a7c6a37beda2402b
 * CVE: none
 * Original file: Source/cmPkgConfigResolver.cxx
 * Original functions: cmPkgConfigResolver::ResolveStrict(),
 *                      ResolvePermissive(), ResolveBestEffort()
 *
 * Bug: `env` was taken BY VALUE, so each call got its own stack copy. The
 * returned cmPkgConfigResult retained a pointer back into that env (so
 * cmPkgConfigResult::Libs() could later fall back to querying it). Once
 * the by-value parameter's stack frame is popped at function return, that
 * stored pointer refers to destroyed stack memory.
 */
#include <string>
#include <vector>

struct PkgConfigEnv
{
  std::vector<std::string> LibDirs;
};

struct PkgConfigResult
{
  PkgConfigEnv const* Env = nullptr; /* pointer back into whatever env was
                                        passed to ResolveBestEffort() */

  std::vector<std::string> Libs() const
  {
    /* Falls back to querying the environment when a key wasn't found in
       the result directly -- this is where the stale pointer bites. */
    if (this->Env) {
      return this->Env->LibDirs; /* use-after-free if Env is dangling */
    }
    return {};
  }
};

struct PkgConfigResolverLike
{
  static PkgConfigResult ResolveBestEffortOld(PkgConfigEnv env)
  {
    PkgConfigResult result;
    result.Env = &env; /* pointer into the BY-VALUE parameter's stack copy */
    return result;
  }

  /* --- BEFORE (vulnerable) snippet begins --- */
  static PkgConfigResult ResolvePermissiveOld(PkgConfigEnv env)
  {
    PkgConfigResult config = ResolveBestEffortOld(std::move(env));
    /* `config.Env` already dangles here: it pointed at ResolveBestEffortOld's
       own by-value `env` parameter, whose stack frame is already gone. */
    return config;
  }
  /* --- BEFORE (vulnerable) snippet ends --- */
};

int reproduce_bug(void)
{
  PkgConfigEnv env;
  env.LibDirs = { "/usr/lib", "/usr/local/lib" };

  PkgConfigResult config = PkgConfigResolverLike::ResolvePermissiveOld(env);

  /* config.Env points at a destroyed stack copy from deep inside the two
     nested by-value calls above. */
  std::vector<std::string> libs = config.Libs(); /* use-after-free */
  (void)libs;
  return 0;
}
