import unittest

from bench.metrics import (
    build_60fps_frame_sizes,
    calc_rtt_stats,
    calc_video_stats,
    classify_verdict,
    percentile,
)


class TestMetrics(unittest.TestCase):
    def test_percentile_interpolation(self):
        self.assertEqual(percentile([], 50), 0.0)
        self.assertEqual(percentile([42.0], 95), 42.0)
        self.assertAlmostEqual(percentile([10.0, 20.0, 30.0, 40.0], 50), 25.0)
        self.assertAlmostEqual(percentile([10.0, 20.0, 30.0, 40.0], 95), 38.5)

    def test_calc_rtt_stats(self):
        st = calc_rtt_stats([10.0, 20.0, 30.0, 40.0], total_sent=5)
        self.assertEqual(st["sent"], 5)
        self.assertEqual(st["recv"], 4)
        self.assertEqual(st["loss_pct"], 20.0)
        self.assertEqual(st["min_ms"], 10.0)
        self.assertEqual(st["max_ms"], 40.0)
        self.assertEqual(st["p50_ms"], 25.0)

        empty = calc_rtt_stats([], total_sent=5)
        self.assertEqual(empty["loss_pct"], 100.0)
        self.assertIsNone(empty["p50_ms"])

    def test_build_60fps_frame_sizes_cadence_and_budget(self):
        sizes = build_60fps_frame_sizes(target_mbps=30.0, num_frames=180, fps=60)
        self.assertEqual(len(sizes), 180)
        # Keyframes at 0, 60, 120 should be ~3x P-frames
        self.assertGreater(sizes[0], sizes[1] * 2.5)
        self.assertGreater(sizes[60], sizes[61] * 2.5)
        total_mbps = sum(sizes) * 8.0 / 3.0 / 1_000_000.0
        self.assertAlmostEqual(total_mbps, 30.0, delta=0.5)

    def test_calc_video_stats_stutter_and_skew_immunity(self):
        # Clock skew: sender ts_us is 10 hours behind receiver recv_ts_us; arrival gap is immune!
        skew = 10 * 3600 * 1_000_000
        records = [
            (0, 0, skew + 0, 10000, 45.0),
            (1, 16667, skew + 16667, 10000, 46.0),
            (2, 33334, skew + 55000, 10000, 52.0),  # gap 38.33ms -> stutter (>33.3)
            (3, 50001, skew + 110000, 10000, 60.0),  # gap 55ms -> stutter + freeze (>50)
        ]
        st = calc_video_stats(records, target_mbps=5.0, total_frames=4, fps=60, total_pkts_sent=40, total_pkts_recv=38)
        self.assertEqual(st["frame_delivery_pct"], 100.0)
        self.assertEqual(st["stutter_gt33ms_cnt"], 2)
        self.assertEqual(st["freeze_gt50ms_cnt"], 1)
        self.assertEqual(st["pkt_loss_pct"], 5.0)
        self.assertEqual(st["frame_rtt_p50_ms"], 49.0)

    def test_classify_verdict(self):
        self.assertIn("不可用", classify_verdict({"status": "blocked"}))
        self.assertIn("跳过", classify_verdict({"status": "skipped"}))
        self.assertIn("异常", classify_verdict({"status": "error"}))
        self.assertEqual(
            classify_verdict(
                {
                    "status": "ok",
                    "max_bw_mbps": 100.0,
                    "rtt": {"p95_ms": 52.0},
                    "video": {"30": {"frame_delivery_pct": 100.0, "stutter_gt33ms_pct": 0.0}},
                }
            ),
            "30Mbps+ 原画推荐",
        )
        self.assertEqual(
            classify_verdict(
                {
                    "status": "ok",
                    "max_bw_mbps": 3.8,
                    "rtt": {"p95_ms": 90.0},
                    "video": {"3": {"frame_delivery_pct": 100.0, "stutter_gt33ms_pct": 0.0}},
                }
            ),
            "3Mbps 保底可用",
        )


if __name__ == "__main__":
    unittest.main()
