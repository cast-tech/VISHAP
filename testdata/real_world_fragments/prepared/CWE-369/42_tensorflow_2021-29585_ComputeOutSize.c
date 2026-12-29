/*
 * Repo: tensorflow/tensorflow
 * Commit: 49847ae69a4e1a97ae7f2db5e217c77721e37948
 * CVE: CVE-2021-29585
 * NVD CWE: CWE-369
 * Original file: unknown
 * Original function: ComputeOutSize
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): TensorFlow is an end-to-end open source platform for machine learning. The TFLite computation for size of output after padding, `ComputeOutSize`(https://github.com/tensorflow/tensorflow/blob/0c9692ae7b1671c983569e5d3de5565843d500cf/tensorflow/lite/kernels/padding.h#L43-L55), does not check that the `stride` argument is
 * Fix (changed lines, for reference):
 *   + 
 *   +   // TODO(b/186448822): This uses 0 since the function has no other way to
 *   +   // report error case
 *   +   if (stride == 0) return 0;
 *   + 
 */
inline int ComputeOutSize(TfLitePadding padding, int image_size,
                          int filter_size, int stride, int dilation_rate = 1) {
  int effective_filter_size = (filter_size - 1) * dilation_rate + 1;
  switch (padding) {
    case kTfLitePaddingSame:
      return (image_size + stride - 1) / stride;
    case kTfLitePaddingValid:
      return (image_size + stride - effective_filter_size) / stride;
    default:
      return 0;
  }
}
