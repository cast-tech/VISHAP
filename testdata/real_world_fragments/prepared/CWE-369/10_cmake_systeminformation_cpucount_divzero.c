/*
 * Repo: cmake (vendored copy: Source/kwsys)
 * Commit: fc5bc3380e122a82bf3866a59834553e9b4c4825
 * CVE: none
 * Original file: Source/kwsys/SystemInformation.cxx
 * Original function: SystemInformationImplementation::RetreiveInformationFromCpuInfoFile()
 *
 * Bug: NumberOfPhysicalCPU is computed from fields parsed out of
 * /proc/cpuinfo and can legitimately come out as 0 on malformed/unusual
 * input (e.g. missing "cpu cores" field parses as 0 via atoi()). It is
 * then used, unchecked, as the divisor of NumberOfLogicalCPU /
 * NumberOfPhysicalCPU.
 */
#include <cstdlib>

struct SystemInformationImplementation
{
  int NumberOfLogicalCPU = 4;
  int NumberOfPhysicalCPU = 0;
  int LogicalProcessorsPerPhysical = 0;

  void ComputeFromCpuInfo(char const* coresField)
  {
    /* --- BEFORE (vulnerable) snippet begins --- */
    int numberOfCoresPerCPU = atoi(coresField); /* 0 for malformed/missing field */
    int maxId = 0;                              /* single "processor" entry seen */

    this->NumberOfPhysicalCPU = numberOfCoresPerCPU * (maxId + 1); /* can be 0 */

    this->LogicalProcessorsPerPhysical =
      this->NumberOfLogicalCPU / this->NumberOfPhysicalCPU; /* divide by zero */
    /* --- BEFORE (vulnerable) snippet ends --- */
  }
};

int reproduce_bug(void)
{
  SystemInformationImplementation info;
  info.ComputeFromCpuInfo(""); /* /proc/cpuinfo missing "cpu cores" field */
  return 0;
}
