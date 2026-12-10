import math
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns

from constant import (
    WIN_LOG_FILE,
    DNS_LOG_FILE,
    SUSPICIOUS_PROCESS_KEYWORDS, 
    SUSPICIOUS_WIN_EVENT_CODES
)
from load import load_wineventlog, load_dns
from visualisation import visualize_top10


sns.set_style("whitegrid")
plt.rcParams["figure.dpi"] = 110


def normalize_wineventlog(df: pd.DataFrame) -> pd.DataFrame:
    """Нормализация: EventCode -> str, хосты -> lowercase, время -> datetime."""
    df = df.copy()
    if "EventCode" in df:
        df["EventCode"] = df["EventCode"].astype(str).str.strip()
    for col in ("host", "ComputerName", "dest_nt_host", "dvc_nt_host"):
        if col in df:
            df[col] = df[col].astype(str).str.lower()
    if "_time" in df:
        df["_time"] = pd.to_datetime(
            df["_time"].astype(str).str.replace(
                r"\s+[A-Za-z]{2,5}$", "", regex=True
            ),
        errors="coerce",
    )
    if "_serial" in df:
        df = df.drop_duplicates(subset=["_serial"])
    return df


def normalize_dns(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        return df
    df = df.copy()
    for col in ("query", "domain", "qname"):
        if col in df:
            df[col] = (
                df[col].astype(str).str.strip().str.lower().str.rstrip(".")
            )
    return df

def analyze_wineventlog(df: pd.DataFrame) -> pd.DataFrame:
    """Возвращает DataFrame со столбцами host, EventCode, category."""
    findings = []

    # (1) подозрительные EventCode
    if "EventCode" in df:
        mask = df["EventCode"].isin(SUSPICIOUS_WIN_EVENT_CODES)
        ev = df[mask].copy()
        if not ev.empty:
            ev["category"] = "WinEventLog: " + ev["EventCode"].map(
                SUSPICIOUS_WIN_EVENT_CODES
            )
            findings.append(ev[["host", "EventCode", "category"]])

    # (2) запуск подозрительных процессов в 4688
    proc = df[df["EventCode"] == "4688"].copy()
    if not proc.empty and "New_Process_Name" in proc:
        def is_bad(name):
            if pd.isna(name):
                return False
            n = str(name).lower()
            return any(k in n for k in SUSPICIOUS_PROCESS_KEYWORDS)

        bad = proc[proc["New_Process_Name"].apply(is_bad)].copy()
        if not bad.empty:
            bad["category"] = "WinEventLog: Suspicious process start"
            findings.append(bad[["host", "EventCode", "category"]])

    # (3) явный триггер для 4703 (эскалация привилегий)
    priv = df[df["EventCode"] == "4703"].copy()
    if not priv.empty:
        priv["category"] = "WinEventLog: Privilege adjusted (4703)"
        findings.append(priv[["host", "EventCode", "category"]])

    if not findings:
        return pd.DataFrame(columns=["host", "EventCode", "category"])
    return pd.concat(findings, ignore_index=True)


def suspicious_domain(domain: str) -> bool:
    """Эвристика: длинные/hex/base32/цифровые метки, высокая энтропия."""
    if not isinstance(domain, str) or not domain:
        return False
    if domain in (".", "localhost", "nan"):
        return False
    label = domain.split(".")[0]
    if len(label) >= 25:
        return True
    if re.fullmatch(r"[a-f0-9]{12,}", label):
        return True
    if label.isdigit():
        return True
    if re.fullmatch(r"[a-z2-7]{20,}", label):
        return True
    if len(label) > 8:
        p = {c: label.count(c) / len(label) for c in set(label)}
        ent = -sum(pi * math.log2(pi) for pi in p.values())
        if ent > 3.5 and any(ch.isdigit() for ch in label):
            return True
    return False


def analyze_dns(df: pd.DataFrame) -> pd.DataFrame:
    """Возвращает DataFrame со столбцами host, category."""
    empty = pd.DataFrame(columns=["host", "category"])
    if df.empty:
        return empty

    domain_col = next(
        (c for c in ("query", "domain", "qname") if c in df), None
    )
    if domain_col is None:
        print("[!] В DNS-логах нет столбца с доменом.")
        return empty

    df = df.copy()
    df["domain"] = df[domain_col].astype(str).str.lower().str.rstrip(".")

    # (1) домены по паттерну
    sus = df[df["domain"].apply(suspicious_domain)].copy()
    if not sus.empty:
        sus["category"] = "DNS: Suspicious domain pattern"

    # (2) редкие домены (один запрос за весь период)
    counts = df["domain"].value_counts()
    rare = df[df["domain"].isin(counts[counts == 1].index)].copy()
    if not rare.empty:
        rare["category"] = "DNS: Rare domain (single query)"

    result = pd.concat(
        [sus, rare], ignore_index=True
    ) if (
        not sus.empty or not rare.empty
    ) else empty
    if result.empty:
        return empty

    # нормализуем имя хоста
    if "host" not in result:
        for c in ("src", "client", "source"):
            if c in result:
                result["host"] = result[c]
                break
    if "host" not in result:
        result["host"] = "unknown"
        py  
    return result[["host", "category"]]


if __name__ == "__main__":
    win_df = normalize_wineventlog(load_wineventlog(WIN_LOG_FILE))
    dns_df = normalize_dns(load_dns(DNS_LOG_FILE))

    print(f"Записей WinEventLog: {len(win_df)}")
    if "EventCode" in win_df:
        print("\nРаспределение EventCode:")
        print(win_df["EventCode"].value_counts().to_string())
    print(f"Записей DNS: {len(dns_df)}" if not dns_df.empty else "DNS-логи отсутствуют.")

    # --- анализ ---
    win_findings = analyze_wineventlog(win_df)
    dns_findings = analyze_dns(dns_df)

    print(f"\nПодозрительных WinEventLog-событий: {len(win_findings)}")
    print(f"Подозрительных DNS-событий:        {len(dns_findings)}")

    if not win_findings.empty:
        print("\nТоп WinEventLog:")
        print(win_findings["category"].value_counts().head(10).to_string())

    # --- визуализация ---
    visualize_top10(win_findings,
                    "Топ-10 подозрительных WinEventLog-событий",
                    "wineventlog_top10.png")
    visualize_top10(dns_findings,
                    "Топ-10 подозрительных DNS-событий",
                    "dns_top10.png")

    combined = pd.concat([win_findings, dns_findings], ignore_index=True)
    visualize_top10(combined,
                    "Топ-10 подозрительных событий (WinEventLog + DNS)",
                    "combined_top10.png")
