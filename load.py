import json
import os
import pandas as pd


def load_wineventlog(path: str) -> pd.DataFrame:
    """Читает JSON-выгрузку Splunk (список объектов с ключом 'result')."""
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    records = [item.get("result", {}) for item in raw]
    return pd.json_normalize(records, sep="_")


def load_dns(path: str) -> pd.DataFrame:
    """Читает DNS-логи (JSON-массив или CSV)."""
    if not path or not os.path.exists(path):
        print(
            f"[!] Файл DNS-логов не найден: {path}. Анализ DNS будет пропущен."
        )
        return pd.DataFrame()
    if path.lower().endswith(".json"):
        with open(path, "r", encoding="utf-8") as f:
            return pd.json_normalize(json.load(f))
    return pd.read_csv(path)