from hsearch.modules.vhost import FilterSpec, ResponseSig, compute_baseline, matches_baseline, random_label


def test_identical_size_filters_by_size():
    spec = compute_baseline([ResponseSig(302, 154, 4, 8), ResponseSig(302, 154, 4, 8)])
    assert spec.mode == "size" and spec.values == [154] and spec.status == 302
    assert spec.ffuf_args() == ["-fs", "154"]
    assert matches_baseline(ResponseSig(302, 154, 4, 8), spec)
    assert not matches_baseline(ResponseSig(200, 5120, 300, 90), spec)


def test_reflected_hostname_falls_back_to_words():
    # Host name is reflected in the body -> size differs but word count is stable.
    spec = compute_baseline([ResponseSig(200, 1012, 50, 20), ResponseSig(200, 1018, 50, 20)])
    assert spec.mode == "words" and spec.values == [50]
    assert spec.ffuf_args() == ["-fw", "50"]


def test_lines_then_auto():
    spec = compute_baseline([ResponseSig(200, 10, 3, 7), ResponseSig(200, 12, 4, 7)])
    assert spec.mode == "lines"
    spec = compute_baseline([ResponseSig(200, 10, 3, 7), ResponseSig(200, 12, 4, 9)])
    assert spec.mode == "auto" and spec.ffuf_args() == ["-ac"]
    assert not matches_baseline(ResponseSig(200, 10, 3, 7), spec)


def test_failed_probes_mean_no_filter():
    spec = compute_baseline([ResponseSig(0, 0, 0, 0), ResponseSig(0, 0, 0, 0)])
    assert spec.mode == "none" and spec.ffuf_args() == []
    # a single failed probe is ignored
    assert compute_baseline([ResponseSig(0, 0, 0, 0), ResponseSig(200, 99, 9, 3)]).mode == "size"


def test_describe_and_random_label():
    assert "size=154" in FilterSpec("size", [154], 302).describe()
    a, b = random_label(), random_label()
    assert a != b and a.startswith("hs") and a.isalnum()
