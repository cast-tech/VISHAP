/*
 * Repo: nsnam/ns-3-dev-git
 * Commit: 88134dd6be96f99e73055f68c939445bb15846c2 ("internet: Prevent
 * freeing a stack variable")
 * CVE: none (caught by ASan in the project's own test suite)
 * Original file: src/internet/test/tcp-header-test.cc
 * Original function: TcpHeaderWithRFC793OptionTestCase::CheckCorrectDeserialize()
 *
 * Bug: ns-3's `TcpOption` (and its subclasses like `TcpOptionNOP`)
 * derive from `Object`, which -- like all ns-3 reference-counted
 * types -- expects to be allocated on the heap via `CreateObject<T>()`
 * and managed exclusively through `Ptr<T>`, ns-3's intrusive smart
 * pointer. `Ptr<T>`'s constructor from a raw pointer calls `Ref()`
 * (bumping the refcount), and once the last `Ptr<T>` referencing an
 * object is destroyed, the refcount hits zero and the object deletes
 * ITSELF (`delete this` inside `Unref()`), exactly as if it had been
 * `new`-ed.
 *
 * The vulnerable test wrote:
 *
 *     TcpHeader source;
 *     TcpHeader destination;
 *     TcpOptionNOP temp;              // plain STACK object, not CreateObject<>()
 *     ...
 *     source.AppendOption(&temp);     // &temp implicitly becomes a Ptr<const TcpOption>
 *
 * `AppendOption(Ptr<const TcpOption> option)` stores that `Ptr` inside
 * `source`'s internal option list, so `source` now holds a live
 * reference to `temp`'s stack address, with the refcounting machinery
 * fully believing `temp` is a heap object it may `delete` once
 * unreferenced. Because `source` is declared BEFORE `temp` in the
 * function, C++ destroys locals in reverse declaration order: `temp`'s
 * automatic storage duration ends first, and then -- when `source`
 * itself is destroyed at function exit -- its stored `Ptr<const
 * TcpOption>` is released, driving the refcount to zero and triggering
 * `delete` on the (former) address of the stack variable `temp`. This
 * is a CWE-590 violation: a heap deallocation function (`delete`,
 * which for a plain-old class ultimately calls `operator delete` /
 * `free()`) invoked on memory that was never allocated by `new`/
 * `malloc()`. The fix changes the test to use `CreateObject<TcpOptionNOP>()`
 * (a genuine heap-allocated, ref-counted object) instead of a stack
 * variable.
 *
 * Verification: compiled with g++ and run under
 * -fsanitize=address,undefined; ASan reports "attempting free on
 * address which was not malloc()-ed" / "... is located in stack of
 * thread ... in main" at the `delete static_cast<const T *>(this);`
 * call reached from `source`'s destructor, i.e. from freeing
 * `TcpOptionNOP temp` below.
 */
#include <cstdio>
#include <vector>

/* Simplified stand-in for ns-3's ns3::SimpleRefCount<T> (the base that
 * ns3::Object ultimately derives from): intrusive refcounting where
 * hitting zero self-deletes, assuming the object was heap-allocated. */
template <typename T>
class SimpleRefCount
{
  public:
    SimpleRefCount()
        : m_count(0)
    {
    }
    virtual ~SimpleRefCount() = default;
    void Ref() const
    {
        ++m_count;
    }
    void Unref() const
    {
        if (--m_count == 0)
        {
            /* real: matches ns3::SimpleRefCount<Base,Parent,Deleter>::Unref(),
             * which calls Deleter::Delete(const_cast<Base*>(this)) --
             * ultimately a plain `delete` on `this`. */
            delete static_cast<const T*>(this);
        }
    }

  private:
    mutable int m_count;
};

/* Simplified stand-in for ns3::Ptr<T> -- the intrusive smart pointer
 * every ns-3 refcounted object is meant to be managed through. */
template <typename T>
class Ptr
{
  public:
    Ptr(T* p = nullptr)
        : m_ptr(p)
    {
        if (m_ptr)
        {
            m_ptr->Ref();
        }
    }
    Ptr(const Ptr& o)
        : m_ptr(o.m_ptr)
    {
        if (m_ptr)
        {
            m_ptr->Ref();
        }
    }
    ~Ptr()
    {
        if (m_ptr)
        {
            m_ptr->Unref();
        }
    }

  private:
    T* m_ptr;
};

/* Stand-ins for src/internet/model/tcp-option.h */
class TcpOption : public SimpleRefCount<TcpOption>
{
  public:
    ~TcpOption() override = default;
};

class TcpOptionNOP : public TcpOption
{
};

/* Stand-in for src/internet/model/tcp-header.h's AppendOption() */
class TcpHeader
{
  public:
    bool AppendOption(Ptr<const TcpOption> option)
    {
        m_options.push_back(option); /* keeps a live Ptr beyond this call */
        return true;
    }

  private:
    std::vector<Ptr<const TcpOption>> m_options;
};

/* --- BEFORE (vulnerable) snippet begins: src/internet/test/tcp-header-test.cc,
 * TcpHeaderWithRFC793OptionTestCase::CheckCorrectDeserialize() --- */
static void
CheckCorrectDeserialize()
{
    TcpHeader source; /* destroyed LAST (reverse declaration order) */
    TcpHeader destination;
    TcpOptionNOP temp; /* CWE-590: plain stack object, not CreateObject<>() */

    source.AppendOption(&temp); /* &temp implicitly wrapped as Ptr<const TcpOption>;
                                    Ref() -> refcount 1, believed heap-owned */

    printf("appended option built from a stack TcpOptionNOP\n");
    /* function returns: temp destructs first, then destination, then
     * source -- whose destructor releases its stored Ptr, dropping the
     * refcount to 0 and calling `delete` on temp's stack address. */
}
/* --- BEFORE (vulnerable) snippet ends --- */

int
main()
{
    CheckCorrectDeserialize();
    return 0;
}
