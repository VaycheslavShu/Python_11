# Анализ логов BOTS v1: WinEventLog + DNS

## 1. Общая информация

| Поле | Значение |
|------|----------|
| Исполнитель | WildHunter |
| Репозиторий | `~/Homwork be VSHE/Python_11` |
| Статус | В работе |
| Дата старта | 2025-12-10 |
| Стек | Python 3.10+, pandas, matplotlib, seaborn |
| Набор данных | BOTS v1 (`botsv1.json` + опционально `botsv1_dns.json`) |
| Тип задачи | Учебный проект / forensic-анализ |
| Трекер | Feature |

## 2. Цель проекта

Автоматизировать поиск подозрительных событий в логах Windows Event Log и DNS, а также визуализировать топ-10 наиболее частых угроз для дальнейшего ручного разбора аналитиком SOC.

## 3. Задачи (Definition of Done)

1. Загрузить оба типа логов (WinEventLog + DNS) в `DataFrame`.
2. Нормализовать данные: `EventCode`, имена хостов, временные метки.
3. Найти подозрительные события по эвристикам (EventID, имена процессов, паттерны DGA, редкие домены).
4. Построить три графика (WinEventLog / DNS / Combined) — топ-10.
5. Сохранить результаты в PNG.
6. Обеспечить устойчивость к отсутствию DNS-файла.

## 4. Структура проекта

```
Python_11/
├── man.py                 # точка входа: оркестрация, анализ
├── load.py                # загрузка WinEventLog и DNS в DataFrame
├── constant.py            # константы: пути, списки EventID, keywords
├── visualisation.py       # построение топ-10 (seaborn)
├── botsv1.json            # исходные WinEventLog (Splunk export)
├── botsv1_dns.json        # опционально: DNS-логи
├── wineventlog_top10.png
├── dns_top10.png
└── combined_top10.png
```

## 5. Функциональность модулей

### 5.1. `load.py`

| Функция | Назначение |
|---------|------------|
| `load_wineventlog(path)` | Читает JSON Splunk-выгрузки (список объектов с ключом `"result"`). |
| `load_dns(path)` | Читает JSON или CSV. Если файла нет — возвращает пустой `DataFrame`. |

### 5.2. `constant.py`

- `WIN_LOG_FILE` — путь к `botsv1.json`
- `DNS_LOG_FILE` — путь к `botsv1_dns.json`
- `SUSPICIOUS_WIN_EVENT_CODES` — словарь `{EventID: описание}`:
  - `4625` — Failed logon
  - `4648` — Logon with explicit credentials
  - `4672` — Special privileges assigned
  - `4697` / `7045` — Service installed
  - `4698` / `4702` — Scheduled task created/modified
  - `4703` — Privilege adjusted
  - `4720` / `4722` / `4738` — Учётные записи
  - `4768` / `4771` / `4776` — Kerberos / NTLM
  - `1102` — Audit log cleared
- `SUSPICIOUS_PROCESS_KEYWORDS` — список подстрок: `powershell`, `cmd.exe`, `wmic`, `psexec`, `mimikatz`, `net.exe`, `netsh`, `reg.exe`, `schtasks`, `mshta`, `rundll32`, `regsvr32`, `certutil`, `bitsadmin`, `vssadmin`, `ntdsutil`, `whoami`, `nltest`, `adfind`.

### 5.3. `man.py`

- `normalize_wineventlog()` — приводит `EventCode` к строке, хосты к нижнему регистру, парсит `_time` (отбрасывает аббревиатуру таймзоны `MDT`/`PST`/`UTC`), удаляет дубликаты по `_serial`.
- `normalize_dns()` — нормализует домен (`lowercase`, срезает точку).
- `analyze_wineventlog()` — три эвристики:
  1. подозрительные EventID;
  2. `4688` с процессом из `SUSPICIOUS_PROCESS_KEYWORDS`;
  3. явный триггер `4703` (эскалация привилегий).
- `suspicious_domain()` — DGA-эвристика: длинная метка (≥25), hex ≥12 символов, полностью цифровая метка, base32 ≥20 символов, высокая энтропия (>3.5 бит) при наличии цифр.
- `analyze_dns()` — паттерны DGA + домены, встретившиеся ровно один раз (индикатор beacon/callback).

### 5.4. `visualisation.py`

- `visualize_top10(findings, title, fname)` — строит горизонтальный `barplot` из seaborn, подписывает значения, сохраняет PNG при указании `fname`, показывает график.

## 6. Алгоритм анализа

```
botsv1.json ──► load_wineventlog ──► normalize_wineventlog
                                            │
                                            ▼
                                  analyze_wineventlog
                                            │
                                            ▼
                                     win_findings (DF)

botsv1_dns.json ─► load_dns ──► normalize_dns ──► analyze_dns
                                            │
                                            ▼
                                     dns_findings (DF)

win_findings + dns_findings ──► visualize_top10 × 3 ──► *.png
```

## 7. Установка и запуск

```bash
python -m venv .venv
source .venv/bin/activate       # Linux/macOS
# .venv\Scripts\activate        # Windows
pip install pandas matplotlib seaborn

python man.py
```

Ожидаемые артефакты:

- `wineventlog_top10.png`
- `dns_top10.png` (если найден DNS-файл)
- `combined_top10.png`

## 8. Результаты на срезе `botsv1.json`

На предоставленном файле содержатся только benign-события от машинных аккаунтов (`we3436srv$`, `we7127srv$` и др.).

| EventID | Кол-во | Классификация |
|---------|--------|---------------|
| 4688 | ~6 | Process creation (Splunk Forwarder) ❌ |
| 4689 | ~4 | Process exit ❌ |
| 4624 | 1 | Logon success (Kerberos) ❌ |
| 4703 | 5 | Privilege adjusted ✅ |

**Итог:** в топ-10 попадает один класс событий — «WinEventLog: Privilege adjusted (4703)».

Для полноценной картины необходим полный датасет BOTS v1, где присутствуют 4625, 4672, 4720 и DNS-логи с C2-доменами.

## 9. Известные проблемы и их решения

| Симптом | Причина | Решение |
|---------|---------|---------|
| `SyntaxError: if__name__ == "__main__"` | Пропущен пробел после `if` | `if __name__ == "__main__":` |
| `NameError: name 'pd' is not defined` | Нет `import pandas as pd` | Добавить в шапку файла |
| `NameError: name 're' is not defined` | Нет `import re` | Добавить в шапку `man.py` |
| `NameError: name 'os' is not defined` | Нет `import os` в `load.py` | Добавить в шапку `load.py` |
| `FutureWarning: _localize` | pandas не парсит `MDT` | `str.replace(r"\s+[A-Za-z]{2,5}$", "", regex=True)` |
| `TypeError: unsupported operand str \| None` | Python < 3.10 | `fname: str = None` или `from __future__ import annotations` |

## 10. Ссылки

- [Документация BOTS v1](https://github.com/splunk/botsv1)
- [pandas.to_datetime](https://pandas.pydata.org/docs/reference/api/pandas.to_datetime.html)
- [seaborn.barplot](https://seaborn.pydata.org/generated/seaborn.barplot.html)
- [Redmine Markdown formatting](https://www.redmine.org/projects/redmine/wiki/RedmineTextFormattingMarkdown)