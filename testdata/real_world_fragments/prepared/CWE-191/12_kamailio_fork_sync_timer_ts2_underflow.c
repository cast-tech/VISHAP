/*
 * Repo: kamailio/kamailio
 * Commit: 8adcf8f0e3ba2fa969583f6630dbd9e3aaecfcac ("core: time_t is
 * unsigned, handle integer underflow correctly")
 * CVE: none
 * Original file: timer_proc.c
 * Original function: fork_sync_timer()
 *
 * Bug: `ticks_t` (typedef'd as `unsigned int`, timer_ticks.h) is used
 * to compute how long the sync-timer child process should sleep
 * before its next callback invocation:
 *     ts2 = interval*1000 - TICKS_TO_MS(get_ticks_raw()) + TICKS_TO_MS(ts1);
 *     ...
 *     if (ts2 > 0) sleep_us(ts2 * 1000);
 * `ts2` is supposed to be "however many milliseconds remain until the
 * next scheduled tick", computed as (nominal interval) minus (time
 * actually elapsed while the timer callback `f()` ran). Whenever the
 * callback takes LONGER than the configured interval -- entirely
 * possible under load, e.g. large routing tables or a slow callback --
 * the elapsed-time term exceeds `interval*1000`, and because every
 * operand is `ticks_t` (unsigned), the subtraction wraps around
 * instead of going negative: the intended "-5000" instead becomes
 * "roughly UINT_MAX-5000", i.e. about 4.29 billion milliseconds
 * (~49 days). The `ts2 > 0` check can never catch this since the
 * wrapped value is unsigned and always > 0, so sleep_us(ts2*1000)
 * sleeps for a huge multiple of that -- effectively hanging the timer
 * process instead of promptly re-running the overdue callback. Fixed
 * by restructuring the comparison to explicitly detect "did we fall
 * behind" (`ts2 > interval`) before it can wrap, sleeping only 1ms to
 * catch up in that case.
 */
#include <stdio.h>
#include <stdint.h>

typedef unsigned int ticks_t; /* matches timer_ticks.h: "must be 32 bits" */

static unsigned long total_sleep_us;

static void sleep_us(unsigned long us)
{
	total_sleep_us += us; /* records what a real sleep_us() would block for */
}

/* --- BEFORE (vulnerable) snippet begins --- */
static void fork_sync_timer_tick(
		ticks_t interval_ms, ticks_t elapsed_ms_this_round)
{
	ticks_t ts2;

	ts2 = interval_ms; /* initial sleep before the first callback */

	if (ts2 > 0)
		sleep_us((unsigned long)ts2 * 1000);
	else
		sleep_us(1000);

	/* CWE-191: if the callback took longer than `interval_ms`
	 * (elapsed_ms_this_round > interval_ms), this subtraction
	 * underflows -- `ticks_t` is unsigned, so instead of a small or
	 * negative "already overdue" value, ts2 wraps to a huge unsigned
	 * value close to UINT_MAX. */
	ts2 = interval_ms - elapsed_ms_this_round;

	printf("next-tick ts2 = %u ms (interval=%u, elapsed=%u)\n", ts2,
			interval_ms, elapsed_ms_this_round);

	if (ts2 > 0)
		sleep_us((unsigned long)ts2 * 1000); /* sleeps ~49 days instead
												 * of catching up */
	else
		sleep_us(1000);
}
/* --- BEFORE (vulnerable) snippet ends --- */

int main(void)
{
	/* A timer configured for a 5-second interval whose callback took
	 * 7.2 seconds to run this round -- entirely plausible under load
	 * -- falls behind by 2200ms, which should trigger a short 1ms
	 * "catch up" sleep, not a multi-week stall. */
	ticks_t interval_ms = 5000;
	ticks_t elapsed_ms_this_round = 7200;

	total_sleep_us = 0;
	fork_sync_timer_tick(interval_ms, elapsed_ms_this_round);

	printf("total simulated sleep: %lu us (%.1f days)\n", total_sleep_us,
			total_sleep_us / 1000000.0 / 86400.0);

	if (total_sleep_us > 1000000UL * 86400UL) {
		printf("BUG CONFIRMED: timer child would sleep for days instead of "
			   "catching up\n");
		return 1;
	}
	return 0;
}
