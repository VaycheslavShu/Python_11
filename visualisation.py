import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns


def visualize_top10(findings: pd.DataFrame, title: str, fname: str | None = None):
    if findings.empty:
        print(f"[!] Нет данных для графика: {title}")
        return
    counts = findings["category"].value_counts().head(10)

    plt.figure(figsize=(11, 6))
    ax = sns.barplot(x=counts.values, y=counts.index, palette="Reds_r")
    for i, v in enumerate(counts.values):
        ax.text(v + max(counts.values) * 0.01, i, str(v), va="center", fontsize=9)
    plt.title(title, fontsize=13)
    plt.xlabel("Количество событий")
    plt.ylabel("Тип события")
    plt.tight_layout()
    if fname:
        plt.savefig(fname, dpi=150)
    plt.show()