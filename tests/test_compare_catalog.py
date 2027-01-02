import json

import pytest

from guard.compare import main


def test_changes_do_not_update_baseline(tmp_path, capsys):
    a, b = tmp_path / "a", tmp_path / "b"
    a.write_text('[{"name":"old"},{"name":"x","title":"before"}]')
    original = a.read_bytes()
    b.write_text('{"tools":[{"name":"x","title":"after"},{"name":"new"}]}')
    assert main([str(a), str(b)]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "added": ["new"], "removed": ["old"], "changed": ["x"]
    }
    assert a.read_bytes() == original
    b.write_text('[{"title":"before","name":"x"},{"name":"old"}]')
    assert main([str(a), str(b)]) == 0
    b.write_text('[]')
    assert main([str(a), str(b)]) == 1


@pytest.mark.parametrize("data", ["[]", "{}", "null", "[{}]", '[{"name":"x"},{"name":"x"}]'])
def test_invalid_approval_is_an_input_error(tmp_path, data):
    a = tmp_path / "input.json"
    a.write_text(data)
    with pytest.raises(SystemExit) as exc:
        main([str(a), str(a)])
    assert exc.value.code == 2
