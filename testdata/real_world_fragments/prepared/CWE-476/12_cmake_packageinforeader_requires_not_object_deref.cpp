/*
 * Repo: cmake
 * Commit: 01f8d249bf503f4db178cd1e74e2232eabf0560d
 * CVE: none
 * Original file: Source/cmPackageInfoReader.cxx
 * Original function: cmPackageInfoReader::GetRequirements()
 *
 * Bug: a .cps package-description file's "requires" field is expected to
 * be a JSON object, but a malformed .cps file can supply a JSON string or
 * array there instead. The code began object-style iteration without
 * checking isObject() first.
 */
#include <string>
#include <vector>

/* Minimal JSON::Value stand-in with just enough shape to reproduce the
   bug: a "requires" value that can hold a string, an array, or an object,
   where only the object form supports begin()/end() key/value iteration. */
struct JsonValueLike
{
  enum class Kind
  {
    String,
    Array,
    Object
  } kind;

  bool isObject() const { return kind == Kind::Object; }

  /* In the real jsoncpp, calling begin()/end() on a non-object Value and
     then dereferencing member iterators reads through internal state that
     is only valid for the object representation -- effectively a
     null/invalid internal pointer dereference for the wrong Value kind. */
  struct iterator
  {
    JsonValueLike const* owner;
    bool operator!=(iterator const& other) const { return owner != other.owner; }
    void operator++() {}
    std::string key() const
    {
      if (owner->kind != Kind::Object) {
        /* Simulates jsoncpp crashing / dereferencing a null internal
           pointer when member iteration is attempted on a non-object. */
        return *static_cast<std::string*>(nullptr); /* NULL deref */
      }
      return "some_key";
    }
  };
  iterator begin() const { return iterator{ this }; }
  iterator end() const { return iterator{ nullptr }; }
};

struct PackageRequirement
{
  std::string name;
};

static std::vector<PackageRequirement> GetRequirementsOld(
  JsonValueLike const& requirementObjects)
{
  std::vector<PackageRequirement> requirements;

  /* --- BEFORE (vulnerable) snippet begins --- */
  for (auto ri = requirementObjects.begin(), re = requirementObjects.end();
       ri != re; ++ri) {
    requirements.push_back(PackageRequirement{ ri.key() }); /* NULL deref when
                                                                requirementObjects
                                                                isn't an object */
  }
  /* --- BEFORE (vulnerable) snippet ends --- */

  return requirements;
}

int reproduce_bug(void)
{
  /* Corresponds to a .cps file with: "requires": "Broken"  (a string, not
     an object). */
  JsonValueLike requires_field{ JsonValueLike::Kind::String };
  std::vector<PackageRequirement> reqs = GetRequirementsOld(requires_field);
  return (int)reqs.size();
}
