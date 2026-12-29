/*
 * Repo: tensorflow/tensorflow
 * Commit: f61c57bd425878be108ec787f4d96390579fb83e
 * CVE: CVE-2021-29596
 * NVD CWE: CWE-369
 * Original file: embedding_lookup.cc
 * Original function: EvalSimple
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): TensorFlow is an end-to-end open source platform for machine learning. The implementation of the `EmbeddingLookup` TFLite operator is vulnerable to a division by zero error(https://github.com/tensorflow/tensorflow/blob/e4b29809543b250bc9b19678ec4776299dd569ba/tensorflow/lite/kernels/embedding_lookup.cc#L73-L74). An att
 * Fix (changed lines, for reference):
 *   +   if (row_size == 0) {
 *   +     // Propagate empty tensor if input is empty
 *   +     return kTfLiteOk;
 *   +   }
 */
TfLiteStatus EvalSimple(TfLiteContext* context, TfLiteNode* node,
                        const TfLiteTensor* lookup, const TfLiteTensor* value,
                        TfLiteTensor* output) {
  const int row_size = SizeOfDimension(value, 0);
  const int row_bytes = value->bytes / row_size;

  char* output_raw = GetTensorData<char>(output);
  const char* value_raw = GetTensorData<char>(value);
  const int32_t* lookup_data = GetTensorData<int32_t>(lookup);
  for (int i = 0; i < SizeOfDimension(lookup, 0); i++) {
    int idx = lookup_data[i];
    if (idx >= row_size || idx < 0) {
      context->ReportError(context,
                           "Embedding Lookup: index out of bounds. "
                           "Got %d, and bounds are [0, %d]",
                           idx, row_size - 1);
      return kTfLiteError;
    } else {
      std::memcpy(output_raw + i * row_bytes, value_raw + idx * row_bytes,
                  row_bytes);
    }
  }

  return kTfLiteOk;
}
