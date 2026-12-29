/*
 * Repo: microsoft/onnxruntime
 * Commit: f427e3e130... (PR #27789, "Fix heap OOB write in Attention
 * PrepareMask via negative mask_index values")
 * CVE: none (fixed via internal security review / GH PR, no CVE
 * assigned)
 * Original file: onnxruntime/contrib_ops/cpu/bert/attention_helper.h
 * Original function: PrepareMask<T>()
 *
 * Bug: the `Attention` contrib operator's 1D `mask_index` input (an
 * `int32_t` tensor supplied directly by the caller/model file) is
 * read into `end_position` and used, UNVALIDATED, as a loop START
 * index into the operator's own `p_mask` output buffer:
 *
 *     int end_position = mask_index[b_i];
 *     for (int m_i = end_position; m_i < all_sequence_length; m_i++)
 *         p_mask[m_i] = static_cast<T>(mask_filter_value);
 *
 * `mask_index[b_i]` is meant to encode a right-side padding
 * "end position" in `[0, all_sequence_length]`, but nothing enforces
 * that range -- a crafted model/input can make it NEGATIVE (the fix's
 * own regression test uses -10 and -1). When `end_position` is
 * negative, the loop's first iterations write to `p_mask[-10]`,
 * `p_mask[-9]`, ... -- a classic CWE-124 negative-index buffer
 * underwrite, walking backward from an attacker-controlled starting
 * offset before the buffer. Fixed by clamping:
 * `std::max(0, std::min(end_position, all_sequence_length))` (the
 * companion `start_position` computation a few lines below had the
 * exact same missing-lower-bound flaw and got the same fix).
 *
 * Verification: compiled (g++, C++17) and run under
 * -fsanitize=address,undefined; ASan reports "heap-buffer-overflow
 * ... WRITE of size 4 ... located 8 bytes before" the `p_mask` heap
 * region for `mask_index[0] == -2` (a small negative value is used
 * here, rather than the upstream regression test's -10, purely so the
 * out-of-bounds write lands inside ASan's own redzone for THIS
 * allocation rather than reaching into an unrelated, adjacent
 * allocation first -- the underlying negative-index-write mechanism
 * is identical, and -10/-1 reproduce the same class of violation).
 */
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <algorithm>

/* --- BEFORE (vulnerable) snippet begins:
 * onnxruntime/contrib_ops/cpu/bert/attention_helper.h, PrepareMask<T>()
 * (simplified to the 1D-mask, non-causal, single-batch path that
 * reproduces the bug) --- */
template <typename T>
void PrepareMask(const int32_t *mask_index, T *mask_data, int batch_size,
                  int all_sequence_length, float mask_filter_value)
{
    T *p_mask = mask_data;

    for (int b_i = 0; b_i < batch_size; b_i++)
    {
        /* CWE-124: mask_index[b_i] is untrusted model input; no lower
         * bound is enforced before it is used as a loop start index. */
        int end_position = mask_index[b_i];
        for (int m_i = end_position; m_i < all_sequence_length; m_i++)
        {
            p_mask[m_i] = static_cast<T>(mask_filter_value);
        }
        p_mask += all_sequence_length;
    }
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
    const int batch_size = 2;
    const int all_sequence_length = 4;

    /* Same class of crafted input as the upstream regression test (it
     * used -10, -1 for a 2-batch mask_index); a small negative value
     * is used for the first batch here so the resulting write lands
     * inside ASan's own redzone for THIS allocation. */
    int32_t mask_index[batch_size] = {-2, -1};

    float *mask_data = (float *)calloc((size_t)batch_size * all_sequence_length, sizeof(float));

    PrepareMask<float>(mask_index, mask_data, batch_size, all_sequence_length, -10000.0f);

    printf("mask_data[0]=%f\n", mask_data[0]);

    free(mask_data);
    return 0;
}
