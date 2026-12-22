from netpacapp.services.targets import replace_target_name, target_names


def test_target_names_are_split_and_lower_case():
    assert target_names(" Core , r1,,") == {"core", "r1"}
    assert target_names(None) == set() and target_names("") == set()


def test_a_host_is_renamed_only_where_it_is_named():
    assert replace_target_name("core,r1", "r1", "r2") == "core,r2"
    assert replace_target_name("R1", "r1", "r2") == "r2", "names match without case"
    assert replace_target_name("r10,core", "r1", "r2") is None, "r10 is another host"
    assert replace_target_name("", "r1", "r2") is None

