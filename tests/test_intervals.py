from rulefold.intervals import (
    IntervalSet,
    format_ranges,
    int_to_ip,
    ip_to_int,
    parse_cidr,
    ranges_to_cidrs,
)

IPV4 = IntervalSet.span(0, 2**32 - 1)


def test_normalisation_merges_overlapping_and_adjacent_ranges():
    s = IntervalSet.of([(5, 9), (1, 3), (4, 4), (20, 25), (24, 30)])
    assert s.iv == ((1, 9), (20, 30))


def test_intersection_and_subtraction():
    a = IntervalSet.of([(0, 10), (20, 30)])
    b = IntervalSet.of([(5, 22), (28, 40)])
    assert (a & b).iv == ((5, 10), (20, 22), (28, 30))
    assert (a - b).iv == ((0, 4), (23, 27))
    assert (b - a).iv == ((11, 19), (31, 40))
    assert (a | b).iv == ((0, 40),)
    assert (a - a).is_empty()


def test_subtraction_of_a_hole_splits_the_range():
    assert (IntervalSet.span(0, 100) - IntervalSet.span(40, 60)).iv == ((0, 39), (61, 100))


def test_parse_cidr_clears_host_bits_and_defaults_to_host_route():
    assert parse_cidr("10.1.2.3/8") == (ip_to_int("10.0.0.0"), 8)
    assert parse_cidr("192.0.2.7") == (ip_to_int("192.0.2.7"), 32)


def test_minimal_cidr_cover_of_an_unaligned_range():
    ivs = IntervalSet.span(ip_to_int("10.0.0.1"), ip_to_int("10.0.0.6"))
    assert ranges_to_cidrs(ivs) == ["10.0.0.1/32", "10.0.0.2/31", "10.0.0.4/31", "10.0.0.6/32"]


def test_complement_of_a_slash16_round_trips_through_its_cidr_cover():
    hole = IntervalSet.span(ip_to_int("10.20.0.0"), ip_to_int("10.20.255.255"))
    cidrs = ranges_to_cidrs(IPV4 - hole)
    assert len(cidrs) == 16
    rebuilt = IntervalSet.of(
        (parse_cidr(c)[0], parse_cidr(c)[0] + (1 << (32 - parse_cidr(c)[1])) - 1) for c in cidrs
    )
    assert rebuilt == IPV4 - hole
    assert ranges_to_cidrs(IPV4) == ["0.0.0.0/0"]


def test_port_range_formatting():
    assert format_ranges(IntervalSet.of([(22, 22), (1024, 65535)])) == ["22", "1024-65535"]
    assert int_to_ip(ip_to_int("203.0.113.9")) == "203.0.113.9"
