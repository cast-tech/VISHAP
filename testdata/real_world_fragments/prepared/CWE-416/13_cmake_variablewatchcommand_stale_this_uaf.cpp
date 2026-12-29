/*
 * Repo: cmake
 * Commit: f9bb20fe2bf1d9154a3244579ea84400912473b4
 * CVE: none
 * Original file: Source/cmVariableWatchCommand.cxx
 * Original functions: cmVariableWatchCommand::InitialPass(),
 *                      cmVariableWatchCommandVariableAccessed()
 *
 * Bug: variable_watch(var cmd) registered a C-style callback with
 * client_data = this (the command object). The command object is owned by
 * a short-lived cmMakefile/directory scope, but the registered watch
 * itself is kept alive longer (e.g. across configure passes in
 * cmake-gui). When the variable is accessed after the command object has
 * been destroyed, the callback dereferences a stale `this` pointer.
 */
#include <string>
#include <vector>

struct VariableWatchCommandLike
{
  std::string Command;
  bool InCallback = false;

  void VariableAccessed(std::string const& variable)
  {
    /* Real code builds and invokes `this->Command` here. */
    this->InCallback = true;
    (void)variable;
    this->InCallback = false;
  }
};

using WatchCallback = void (*)(std::string const&, void*);

/* --- BEFORE (vulnerable) snippet begins --- */
static void cmVariableWatchCommandVariableAccessed(std::string const& variable,
                                                    void* client_data)
{
  VariableWatchCommandLike* command =
    static_cast<VariableWatchCommandLike*>(client_data);
  command->VariableAccessed(variable); /* use-after-free if `command` (the
                                          owning cmMakefile's command
                                          object) has already been
                                          destroyed */
}

struct VariableWatchLike
{
  struct Entry
  {
    WatchCallback Callback;
    void* ClientData;
  };
  std::vector<std::pair<std::string, Entry>> Watches;

  void AddWatch(std::string const& variable, WatchCallback cb, void* clientData)
  {
    this->Watches.push_back({ variable, Entry{ cb, clientData } });
  }

  void Fire(std::string const& variable)
  {
    for (auto& w : this->Watches) {
      if (w.first == variable) {
        w.second.Callback(variable, w.second.ClientData);
      }
    }
  }
};
/* --- BEFORE (vulnerable) snippet ends --- */

int reproduce_bug(void)
{
  VariableWatchLike globalWatch; /* outlives the makefile/command below,
                                    mirroring cmake-gui's long-lived
                                    cmake instance */

  {
    /* Short-lived "directory scope": the command object is destroyed when
       this block ends, but the watch it registered above is not removed. */
    VariableWatchCommandLike command;
    command.Command = "message";
    globalWatch.AddWatch("myvar", cmVariableWatchCommandVariableAccessed,
                         &command);
  } /* `command` destroyed here; globalWatch still holds a pointer to it */

  globalWatch.Fire("myvar"); /* use-after-free of the destroyed `command` */
  return 0;
}
