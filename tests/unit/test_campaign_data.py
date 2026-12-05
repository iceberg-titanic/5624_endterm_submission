import gzip
import hashlib
import json

import pytest
from scripts.campaign_data import data_bytes, exists, load_jsonl


def test_compressed_results_preserve_original_bytes_and_rows(tmp_path):
    original=b'{"id":"one","value":"\\u200b"}\n{"id":"two","value":1}\n'
    path=tmp_path/'corpus.jsonl'
    with gzip.open(str(path)+'.gz','wb') as f:f.write(original)
    assert exists(path)
    assert hashlib.sha256(data_bytes(path)).digest()==hashlib.sha256(original).digest()
    assert load_jsonl(path)==[json.loads(line) for line in original.splitlines()]
    assert not path.exists()


def test_plaintext_remains_supported(tmp_path):
    path=tmp_path/'offline.jsonl';path.write_text('{"id":"one"}\n')
    assert exists(path) and load_jsonl(path)==[{'id':'one'}]


def test_corrupted_archive_is_not_silently_accepted(tmp_path):
    path=tmp_path/'corpus.jsonl'
    (tmp_path/'corpus.jsonl.gz').write_bytes(b'broken archive')
    with pytest.raises(OSError):data_bytes(path)


def test_missing_data_is_not_treated_as_an_empty_campaign(tmp_path):
    path=tmp_path/'missing.jsonl'
    assert not exists(path)
    with pytest.raises(FileNotFoundError):load_jsonl(path)
