/*
 * Repo: cmake
 * Commit: fe27879c6b37d09084a740de843a54d39727c0f0
 * CVE: none
 * Original file: Source/cmDependsJavaParserHelper.h / .cxx
 * Original class: cmDependsJavaParserHelper::CurrentClass
 *
 * Bug: NestedClasses is only initialized by the DEFAULT constructor. The
 * copy constructor delegates entirely to operator=() without first
 * initializing NestedClasses, so operator=() dereferences an
 * uninitialized pointer (this->NestedClasses->clear()).
 */
#include <algorithm>
#include <iterator>
#include <string>
#include <vector>

class CurrentClass
{
public:
  std::string Name;
  std::vector<CurrentClass>* NestedClasses;

  CurrentClass() { this->NestedClasses = new std::vector<CurrentClass>; }
  ~CurrentClass() { delete this->NestedClasses; }

  CurrentClass& operator=(CurrentClass const& c)
  {
    /* --- BEFORE (vulnerable) snippet begins --- */
    this->NestedClasses->clear(); /* uninitialized when called from the
                                     copy constructor below */
    this->Name = c.Name;
    std::copy(c.NestedClasses->begin(), c.NestedClasses->end(),
             std::back_inserter(*this->NestedClasses));
    return *this;
    /* --- BEFORE (vulnerable) snippet ends --- */
  }

  /* --- BEFORE (vulnerable) snippet begins --- */
  CurrentClass(CurrentClass const& c) { (*this) = c; } /* NestedClasses is
                                                          never initialized
                                                          before operator=
                                                          runs */
  /* --- BEFORE (vulnerable) snippet ends --- */
};

int reproduce_bug(void)
{
  CurrentClass original;
  original.Name = "Outer";

  CurrentClass copy(original); /* copy ctor -> operator= on uninitialized
                                  NestedClasses pointer */
  return 0;
}
