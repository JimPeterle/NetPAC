import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from netpacapp.services.workflow_values import MAX_OUTPUT_BYTES, extra_vars_yaml, parse_outputs, read_output_file, value_env, values_yaml

CALLBACK_DIR = Path(__file__).resolve().parent.parent / "app" / "netpacapp" / "ansible_plugins" / "callback"


def test_outputs():
    assert parse_outputs(b"") == ({}, None)
    assert parse_outputs(b'{"version": "17.9", "hosts": ["r1"]}') == ({"version": "17.9", "hosts": ["r1"]}, None)


@pytest.mark.parametrize("raw, problem", [
    (b"version=17.9", "valid JSON"),
    (b"\xff\xfe", "valid JSON"),
    (b"[1, 2]", "JSON object"),
    (b'{"my-version": 1}', "invalid name"),
    (b'{"a": "' + b"x" * MAX_OUTPUT_BYTES + b'"}', "64 KB"),
])
def test_invalid_outputs(raw, problem):
    values, error = parse_outputs(raw)
    assert values is None and problem in error


def test_deleted_output_file_means_no_values(tmp_path):
    assert read_output_file(tmp_path / "missing.json") == ({}, None)


def test_environment_variables():
    env = value_env({"version": "17.9", "count": 3, "ok": True, "hosts": ["r1", "r2"], "info": {"a": 1}})
    assert env == {"NETPAC_VAR_VERSION": "17.9", "NETPAC_VAR_COUNT": "3", "NETPAC_VAR_OK": "true",
                   "NETPAC_VAR_HOSTS": "r1,r2", "NETPAC_VAR_INFO": '{"a": 1}'}


def test_texts_are_marked_unsafe_for_ansible():
    text = values_yaml({"banner": "{{ lookup('pipe', 'id') }}", "count": 3, "list": ["a"]})
    tags = [node.tag for node in yaml.compose(text).value[0]]
    assert tags[1] == "!unsafe"
    assert "count: 3" in text and '!unsafe "a"' in text


@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="needs Ansible")
def test_values_pass_through_ansible(tmp_path):
    # The whole way: set_stats → callback → file, and the extra vars file → playbook without templating
    banner = "{{ lookup('pipe', 'echo hacked') }}"
    (tmp_path / "in.yml").write_text(values_yaml({"banner": banner, "count": 3, "nested": {"list": [banner]}}))
    (tmp_path / "play.yml").write_text("""
- hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - ansible.builtin.set_stats:
        data:
          banner: "{{ banner }}"
          inner: "{{ nested.list[0] }}"
          count: "{{ count | int + 1 }}"
""")
    out = tmp_path / "out.json"
    env = {**os.environ, "ANSIBLE_CALLBACK_PLUGINS": str(CALLBACK_DIR), "NETPAC_OUTPUT_FILE": str(out)}
    result = subprocess.run(["ansible-playbook", "-i", "localhost,", str(tmp_path / "play.yml"), "-e", f"@{tmp_path}/in.yml"],
                            env=env, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    values = json.loads(out.read_text())
    assert values["banner"] == values["inner"] == banner
    assert int(values["count"]) == 4


def test_only_untrusted_extra_vars_are_marked():
    text = extra_vars_yaml({"own": "{{ 1 + 1 }}", "typed": "{{ 2 + 2 }}", "flag": "yes"}, ["typed"])
    tags = {key.value: value.tag for key, value in yaml.compose(text).value}
    assert tags == {"own": "tag:yaml.org,2002:str", "typed": "!unsafe", "flag": "tag:yaml.org,2002:str"}


@pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="needs Ansible")
def test_typed_template_is_not_executed(tmp_path):
    marker = tmp_path / "hacked"
    (tmp_path / "vars.yml").write_text(extra_vars_yaml({"own": "{{ 40 + 2 }}", "typed": f"{{{{ lookup('pipe', 'touch {marker}') }}}}"}, ["typed"]))
    (tmp_path / "play.yml").write_text("""
- hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - ansible.builtin.debug:
        msg: "own={{ own }} typed={{ typed }}"
""")
    result = subprocess.run(["ansible-playbook", "-i", "localhost,", str(tmp_path / "play.yml"), "-e", f"@{tmp_path}/vars.yml"],
                            capture_output=True, text=True)
    assert result.returncode == 0 and "own=42" in result.stdout, result.stdout + result.stderr
    assert not marker.exists()
