from astra.utils.entropy import calculate_entropy


def test_empty_entropy():
    assert calculate_entropy(b"") == 0.0


def test_constant_entropy():
    assert calculate_entropy(b"A" * 1000) == 0.0
