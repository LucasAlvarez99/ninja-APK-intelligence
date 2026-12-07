import zipfile, struct
from pathlib import Path
import pytest
import analyzer, apkinfo
from conftest import REAL_APK


def make_zip(path, files):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return path


def run(apk, tmp_path, cancel=None):
    return analyzer.analyze_apk(apk, tmp_path / "out", "", lambda s: None, cancel)


def test_zip_invalido(tmp_path):
    p = tmp_path / "malo.apk"; p.write_bytes(b"esto no es un zip")
    with pytest.raises(RuntimeError, match="no es un APK válido"):
        run(p, tmp_path)


def test_extraccion_conserva_rutas_y_no_pisa(tmp_path):
    apk = make_zip(tmp_path / "a.apk", {"res/layout/main.xml": "<x>daily reward</x>", "res/layout-land/main.xml": "<x>gold balance</x>"})
    notes = []
    analyzer.extract_text_resources(apk, tmp_path / "d", notes)
    assert (tmp_path / "d/res/layout/main.xml").exists() and (tmp_path / "d/res/layout-land/main.xml").exists()


def test_rutas_inseguras_omitidas(tmp_path):
    apk = make_zip(tmp_path / "a.apk", {"../evil.txt": "x", "/abs.txt": "x", "ok.txt": "hola"})
    notes = []
    analyzer.extract_text_resources(apk, tmp_path / "d", notes)
    assert not (tmp_path / "evil.txt").exists()
    assert (tmp_path / "d/ok.txt").exists()
    assert any("rutas inseguras" in n for n in notes)


def test_ratio_sospechoso_y_tamano(tmp_path):
    apk = make_zip(tmp_path / "a.apk", {"bomba.txt": "A" * 900_000, "grande.txt": "B" * 1_200_000})
    notes = []
    analyzer.extract_text_resources(apk, tmp_path / "d", notes)
    assert not (tmp_path / "d/bomba.txt").exists() and not (tmp_path / "d/grande.txt").exists()
    assert len(notes) == 2


def test_limite_de_entradas(tmp_path, monkeypatch):
    monkeypatch.setitem(analyzer.LIMITS, "max_entries", 3)
    apk = make_zip(tmp_path / "a.apk", {f"f{i}.txt": "x" for i in range(10)})
    with pytest.raises(RuntimeError, match="entradas"):
        analyzer.extract_text_resources(apk, tmp_path / "d", [])


def test_terminos_por_palabra_no_subcadena(tmp_path):
    apk = make_zip(tmp_path / "a.apk", {"a.txt": "border bitcoin getGoldBalance", "b.txt": "daily reward"})
    r = run(apk, tmp_path)
    por_archivo = {f["file"]: f["terms"] for f in r["findings"]}
    assert "a.txt" in por_archivo and set(por_archivo["a.txt"]) == {"balance", "gold"}
    assert "daily" in por_archivo["b.txt"]


def test_apk_sin_manifiesto_degrada_con_aviso(tmp_path):
    r = run(make_zip(tmp_path / "a.apk", {"x.txt": "hola"}), tmp_path)
    assert r["app"] is None and r["rules"] == []
    assert any("androguard" in n for n in r["notes"])


def test_cancelacion(tmp_path):
    import threading
    ev = threading.Event(); ev.set()
    with pytest.raises(analyzer.Cancelled):
        run(make_zip(tmp_path / "a.apk", {"x.txt": "hola"}), tmp_path, ev)


def test_jadx_inexistente_se_informa(tmp_path):
    apk = make_zip(tmp_path / "a.apk", {"x.txt": "hola"})
    r = analyzer.analyze_apk(apk, tmp_path / "o", str(tmp_path / "nada.bat"), lambda s: None)
    assert "No se encontró JADX" in r["status_message"] and not r["jadx_used"]


# ── redacción y reglas ──

def test_secretos_se_redactan(tmp_path):
    key = "AIza" + "A" * 35
    acc, seen = [], set()
    apkinfo.find_secrets(f'api="{key}"', "x.xml", acc, seen)
    assert acc and key not in str(acc) and "AIza" in acc[0]["preview"]


def test_urls_sin_querystring_y_filtradas():
    acc = {}
    apkinfo.find_urls("http://api.juego.com/v1/x?token=SECRETO https://schemas.android.com/apk/res/android", "s", acc)
    out = apkinfo.finalize_urls(acc)
    assert [u["host"] for u in out] == ["api.juego.com"] and out[0]["cleartext"] and "SECRETO" not in out[0]["sample"]


def test_reglas():
    info = {"flags": {"debuggable": "true", "allowBackup": "false"}, "min_sdk": 21, "target_sdk": 33,
            "signing": {"v1": True, "v2": True, "v3": False, "certificates": [{"subject": "Common Name: Android Debug", "sha256": "AA"}]},
            "components": [{"kind": "service", "name": "a.S", "exported": True, "launcher": False, "permission": None},
                           {"kind": "activity", "name": "a.Main", "exported": True, "launcher": True, "permission": None}],
            "permissions": [{"name": "android.permission.CAMERA", "dangerous": True}], "native_libs": {}, "obfuscation_ratio": 0.9}
    ids = {r["rule"] for r in apkinfo.evaluate_rules(info, [], [])}
    assert {"MANIFEST_DEBUGGABLE", "DEBUG_CERTIFICATE", "EXPORTED_COMPONENTS", "DANGEROUS_PERMISSIONS", "OBFUSCATED"} <= ids
    assert "MANIFEST_ALLOW_BACKUP" not in ids
    exp = next(r for r in apkinfo.evaluate_rules(info, [], []) if r["rule"] == "EXPORTED_COMPONENTS")
    assert exp["evidence"] == ["service: a.S"]      # el launcher no cuenta como expuesto


# ── integración con un APK real (opcional) ──

@pytest.mark.skipif(not REAL_APK, reason="definí NINJA_TEST_APK con la ruta de un APK real")
def test_apk_real(tmp_path):
    r = run(Path(REAL_APK), tmp_path)
    assert r["app"]["package"] and r["app"]["dex_files"] >= 1
    assert "androguard" in r["tools"] and r["rules"] is not None
