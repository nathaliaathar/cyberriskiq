# Title: Draw classification comparison charts
# Explanation: Keep the review charts small and labeled for a first-time reader.

import matplotlib.pyplot as plt
import seaborn as sns

sns.set_theme(style="whitegrid")


def plot_recall_at_k(capacity_df, k, title, output_path):
    # Title: Plot recall at one review capacity
    # Explanation: Compare how many KEV CVEs each ranking captures in the same queue size.
    plot_df = capacity_df.loc[capacity_df["k"] == k].copy()
    fig, ax = plt.subplots(figsize=(8, 4.5))
    sns.barplot(data=plot_df, x="strategy", y="recall_at_k", ax=ax)
    ax.set_title(title)
    ax.set_xlabel("Ranking strategy")
    ax.set_ylabel("Recall@" + str(k))
    ax.tick_params(axis="x", rotation=25)
    fig.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.show()


def plot_feature_importance(importance_df, title, output_path, top_n=15):
    # Title: Plot the strongest model inputs
    # Explanation: Show the largest coefficients or importances without listing every encoded column.
    plot_df = importance_df.head(top_n).copy()
    plot_df = plot_df.sort_values("absolute_value", ascending=True)
    fig, ax = plt.subplots(figsize=(8, 6))
    ax.barh(plot_df["feature"], plot_df["value"])
    ax.set_title(title)
    ax.set_xlabel(plot_df["value_type"].iloc[0])
    ax.set_ylabel("Feature")
    fig.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.show()
