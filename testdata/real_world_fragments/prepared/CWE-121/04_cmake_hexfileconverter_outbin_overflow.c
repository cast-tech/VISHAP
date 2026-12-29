/*
 * Repo: cmake
 * Commit: 2e55f86bb38d9215e370abb41767947964426ef6
 * CVE: none
 * Original file: Source/cmHexFileConverter.cxx
 * Original function: OutputBin()
 *
 * Bug: outBuf is a fixed 256-byte stack array. The caller only bounds the
 * line length between MOTOROLA_SREC_MIN_LINE_LENGTH and
 * MOTOROLA_SREC_MAX_LINE_LENGTH, which allows more than 256 decoded data
 * bytes on a crafted Motorola S1 record line. The decode loop below writes
 * one byte per hex pair into outBuf with no check against sizeof(outBuf),
 * so a maximum-length line overflows the stack buffer.
 *
 * Minimal standalone extraction: stdio/string only, real function body
 * preserved.
 */
#include <cstdio>
#include <cstring>

#define MOTOROLA_SREC_MIN_LINE_LENGTH (2 + 2 + 4 + 2)
#define MOTOROLA_SREC_MAX_LINE_LENGTH (2 + 2 + 8 + (256 * 2) + 2)

static bool OutputBin(FILE* file, char const* buf, unsigned int startIndex,
                      unsigned int stopIndex)
{
  bool success = true;
  char hexNumber[3];
  hexNumber[2] = '\0';

  /* --- BEFORE (vulnerable) snippet begins --- */
  char outBuf[256];
  unsigned int outBufCount = 0;
  for (unsigned int i = startIndex; i < stopIndex; i += 2) {
    hexNumber[0] = buf[i];
    hexNumber[1] = buf[i + 1];
    unsigned int convertedByte = 0;
    if (sscanf(hexNumber, "%x", &convertedByte) != 1) {
      success = false;
      break;
    }
    outBuf[outBufCount] = static_cast<char>(convertedByte & 0xff);
    outBufCount++;
  }
  if (success) {
    success = (fwrite(outBuf, 1, outBufCount, file) == outBufCount);
  }
  /* --- BEFORE (vulnerable) snippet ends --- */
  return success;
}

static unsigned int ChompStrlen(char const* line)
{
  if (!line) {
    return 0;
  }
  unsigned int length = static_cast<unsigned int>(strlen(line));
  if ((line[length - 1] == '\n') || (line[length - 1] == '\r')) {
    length--;
  }
  if ((line[length - 1] == '\n') || (line[length - 1] == '\r')) {
    length--;
  }
  return length;
}

/* see http://www.die.net/doc/linux/man/man5/srec.5.html */
static bool ConvertMotorolaSrecLine(char const* buf, FILE* outFile)
{
  unsigned int slen = ChompStrlen(buf);
  if ((slen < MOTOROLA_SREC_MIN_LINE_LENGTH) ||
      (slen > MOTOROLA_SREC_MAX_LINE_LENGTH)) {
    return false;
  }
  if (slen % 2 == 1) {
    return false;
  }
  /* An S1 record can legitimately decode to up to 255+ data bytes, more
     than fits in OutputBin's 256-byte outBuf once combined with the
     address/checksum bytes also written through the same loop. */
  return OutputBin(outFile, buf, 4, slen - 2);
}
