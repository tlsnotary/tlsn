#!/usr/bin/env python3
"""
Benchmark regression report for TLSNotary.

Compares two benchmark CSV files per benchmark configuration and emits a
review-oriented Markdown report. It does not fail the run by default; use
--strict if you want a non-zero exit code for notable slowdowns.
"""

import argparse
import os
import sys

import pandas as pd


KEY_COLUMNS = [
    "group",
    "name",
    "latency",
    "bandwidth",
    "upload_size",
    "download_size",
    "defer_decryption",
    "proxy",
    "tls_version",
    "mpc_network",
]

METRIC_COLUMNS = [
    "time_total",
    "time_preprocess",
    "time_online",
    "uploaded_total",
    "downloaded_total",
]


def parse_args():
    parser = argparse.ArgumentParser(description="Generate benchmark regression report")
    parser.add_argument("baseline", nargs="?", help="Path to baseline metrics CSV")
    parser.add_argument("comparison", nargs="?", help="Path to comparison metrics CSV")
    parser.add_argument("--commit1", required=True, help="Baseline commit identifier")
    parser.add_argument("--commit2", required=True, help="Comparison commit identifier")
    parser.add_argument("--wasm-baseline", default="", help="Path to WASM baseline metrics CSV")
    parser.add_argument("--wasm-comparison", default="", help="Path to WASM comparison metrics CSV")
    parser.add_argument("--section", default="", help="Optional section title")
    parser.add_argument("--report", default="", help="Path to append the Markdown section to")
    parser.add_argument(
        "--artifacts-dir",
        default="",
        help="Directory with benchmark artifacts for a compact single-matrix report",
    )
    parser.add_argument(
        "--configs",
        default="bench",
        help="Comma-separated benchmark configs for compact report",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit non-zero if any configuration is marked for attention",
    )
    return parser.parse_args()


def load_csv(path):
    try:
        df = pd.read_csv(path)
    except Exception as exc:
        print(f"::error::Failed to load CSV {path}: {exc}")
        sys.exit(1)
    return drop_warmup_rows(df)


def drop_warmup_rows(df):
    """Exclude harness warmup samples from the regression report."""
    mask = pd.Series(True, index=df.index)

    for col in ("group", "name"):
        if col in df.columns:
            values = df[col]
            mask &= values.isna() | values.astype(str).str.strip().eq("")
        else:
            mask &= True

    warmup_values = {
        "bandwidth": 1000,
        "latency": 1,
        "upload_size": 1024,
        "download_size": 4096,
    }
    for col, expected in warmup_values.items():
        if col in df.columns:
            mask &= pd.to_numeric(df[col], errors="coerce").eq(expected)
        else:
            mask &= True

    return df[~mask].copy()


def config_columns(df):
    return [col for col in KEY_COLUMNS if col in df.columns]


def config_base(row):
    group = row.get("group")
    name = row.get("name")
    if pd.isna(group) or group == "":
        group = None
    if pd.isna(name) or name == "":
        name = None

    label = str(group or name or "unnamed")
    if name and name != group:
        label = f"{label} / {name}"
    return label


def config_label(row, varying=()):
    label = config_base(row)
    details = []
    if not pd.isna(row.get("bandwidth")):
        details.append(f"{row['bandwidth']} Mbps")
    if not pd.isna(row.get("latency")):
        details.append(f"{row['latency']} ms")
    if not pd.isna(row.get("upload_size")) and not pd.isna(row.get("download_size")):
        details.append(f"{int(row['upload_size']) / 1024:g}KB↑ {int(row['download_size']) / 1024:g}KB↓")
    if "proxy" in row and bool(row.get("proxy")):
        details.append("proxy")
    if "tls_version" in varying and not pd.isna(row.get("tls_version")):
        details.append(f"TLS {row['tls_version']}")
    if "mpc_network" in varying and not pd.isna(row.get("mpc_network")):
        details.append(str(row["mpc_network"]))
    if "defer_decryption" in varying and not pd.isna(row.get("defer_decryption")):
        details.append("deferred" if bool(row["defer_decryption"]) else "no deferred")

    if details:
        return f"{label} ({', '.join(details)})"
    return label


def metric_stats(series):
    values = series.dropna()
    if values.empty:
        return None
    return {
        "median": float(values.median()),
        "min": float(values.min()),
        "max": float(values.max()),
        "n": int(values.count()),
    }


def format_duration(ms):
    return f"{ms / 1000:.2f}s"


def format_range(stats):
    return f"{format_duration(stats['median'])} [{format_duration(stats['min'])}–{format_duration(stats['max'])}]"


def format_bytes_delta(base, comp):
    delta = comp["median"] - base["median"]
    pct = (delta / base["median"] * 100) if base["median"] else 0
    if delta == 0:
        return "0 B"
    return f"{delta:+,.0f} B ({pct:+.1f}%)"


def classify(base, comp):
    base_median = base["median"]
    comp_median = comp["median"]
    pct = ((comp_median - base_median) / base_median * 100) if base_median else 0
    ranges_overlap = comp["min"] <= base["max"] and base["min"] <= comp["max"]

    if pct <= -5:
        return "improved", "🟢", pct
    if abs(pct) <= 5:
        return "within-noise", "✅", pct
    if pct >= 10 - 1e-9 and not ranges_overlap:
        return "attention", "🟠", pct
    if pct > 5:
        return "watch", "🟡", pct
    return "within-noise", "✅", pct


def grouped_by_config(df, key_cols):
    if not key_cols:
        return {(): df}
    groups = {}
    for key, group in df.groupby(key_cols, dropna=False, sort=False):
        if not isinstance(key, tuple):
            key = (key,)
        normalized = tuple(None if pd.isna(value) else value for value in key)
        groups[normalized] = group
    return groups


def analyze(df1, df2):
    key_cols = [col for col in config_columns(df1) if col in df2.columns]
    if not key_cols:
        key_cols = ["group"] if "group" in df1.columns and "group" in df2.columns else []

    grouped1 = grouped_by_config(df1, key_cols)
    grouped2 = grouped_by_config(df2, key_cols)
    keys = list(dict.fromkeys(list(grouped1.keys()) + list(grouped2.keys())))
    varying = {
        col
        for col in key_cols
        if pd.concat([df1[col], df2[col]], ignore_index=True).dropna().astype(str).nunique() > 1
    }

    rows = []
    for key in keys:
        b_df = grouped1.get(key)
        c_df = grouped2.get(key)

        if b_df is None or c_df is None:
            present = b_df if b_df is not None else c_df
            row = {col: present.iloc[0][col] for col in key_cols if col in present.columns}
            rows.append({
                "config": config_label(row, varying),
                "config_base": config_base(row),
                "key_values": row,
                "status": "missing",
                "icon": "⚪",
                "pct": None,
                "baseline": None,
                "comparison": None,
                "upload_delta": "",
                "download_delta": "",
                "details": "",
            })
            continue

        row = {col: b_df.iloc[0][col] for col in key_cols}
        time_base = metric_stats(b_df.get("time_total", pd.Series(dtype=float)))
        time_comp = metric_stats(c_df.get("time_total", pd.Series(dtype=float)))
        if time_base is None or time_comp is None:
            continue

        status, icon, pct = classify(time_base, time_comp)
        upload_base = metric_stats(b_df.get("uploaded_total", pd.Series(dtype=float)))
        upload_comp = metric_stats(c_df.get("uploaded_total", pd.Series(dtype=float)))
        download_base = metric_stats(b_df.get("downloaded_total", pd.Series(dtype=float)))
        download_comp = metric_stats(c_df.get("downloaded_total", pd.Series(dtype=float)))

        preprocess_base = metric_stats(b_df.get("time_preprocess", pd.Series(dtype=float)))
        preprocess_comp = metric_stats(c_df.get("time_preprocess", pd.Series(dtype=float)))
        online_base = metric_stats(b_df.get("time_online", pd.Series(dtype=float)))
        online_comp = metric_stats(c_df.get("time_online", pd.Series(dtype=float)))

        detail_parts = []
        if preprocess_base and preprocess_comp:
            detail_parts.append(
                f"preprocess: {format_duration(preprocess_base['median'])} → {format_duration(preprocess_comp['median'])}"
            )
        if online_base and online_comp:
            detail_parts.append(
                f"online: {format_duration(online_base['median'])} → {format_duration(online_comp['median'])}"
            )

        rows.append({
            "config": config_label(row, varying),
            "config_base": config_base(row),
            "key_values": row,
            "status": status,
            "icon": icon,
            "pct": pct,
            "baseline": time_base,
            "comparison": time_comp,
            "upload_delta": format_bytes_delta(upload_base, upload_comp) if upload_base and upload_comp else "",
            "download_delta": format_bytes_delta(download_base, download_comp) if download_base and download_comp else "",
            "details": "; ".join(detail_parts),
        })

    return rows


def write_section(rows, commit1, commit2, section=""):
    lines = []
    if section:
        lines.append(f"### {section}")
        lines.append("")

    counts = {
        "attention": sum(1 for r in rows if r["status"] == "attention"),
        "watch": sum(1 for r in rows if r["status"] == "watch"),
        "improved": sum(1 for r in rows if r["status"] == "improved"),
        "within-noise": sum(1 for r in rows if r["status"] == "within-noise"),
        "missing": sum(1 for r in rows if r["status"] == "missing"),
    }

    if counts["attention"]:
        headline = f"🟠 **{counts['attention']} config(s) worth a look**"
    elif counts["watch"]:
        headline = f"🟡 **{counts['watch']} config(s) to watch**"
    else:
        headline = "✅ **All compared configs are within noise**"
    lines.append(headline)
    lines.append("")
    lines.append(f"Baseline `{commit1}` → Comparison `{commit2}`")
    lines.append("")
    lines.append("| Status | Config | Baseline (median [min–max]) | Comparison (median [min–max]) | Change |")
    lines.append("|:---:|---|---:|---:|---:|")

    # Show notable rows first, then watch, then the rest.
    order = {"attention": 0, "watch": 1, "improved": 2, "within-noise": 3, "missing": 4}
    sorted_rows = sorted(rows, key=lambda r: order.get(r["status"], 5))
    for row in sorted_rows:
        if row["baseline"] is None:
            lines.append(f"| {row['icon']} | {row['config']} | — | — | missing in one side |")
            continue
        pct_text = f"{row['pct']:+.1f}%"
        lines.append(
            f"| {row['icon']} | {row['config']} | {format_range(row['baseline'])} | "
            f"{format_range(row['comparison'])} | {pct_text} |"
        )

    lines.append("")
    lines.append("<details>")
    lines.append(f"<summary>Details ({len(rows)} configs)</summary>")
    lines.append("")
    lines.append("| Config | Samples (base/comp) | Upload Δ | Download Δ | Breakdown |")
    lines.append("|---|---:|---:|---:|---|")
    for row in sorted_rows:
        if row["baseline"] is None:
            continue
        samples = f"{row['baseline']['n']}/{row['comparison']['n']}"
        lines.append(
            f"| {row['config']} | {samples} | {row['upload_delta']} | {row['download_delta']} | {row['details']} |"
        )
    lines.append("")
    lines.append("</details>")
    lines.append("")
    lines.append(
        "_No automatic failure: differences are shown for committer review. "
        "🟠 attention · 🟡 watch · ✅ within noise · 🟢 faster · ⚪ missing._"
    )
    lines.append("")
    return "\n".join(lines)


def write_combined_section(rows_by_target, commit1, commit2, section=""):
    lines = []
    if section:
        lines.append(f"### {section}")
        lines.append("")

    configs = []
    for rows in rows_by_target.values():
        for row in rows:
            if row["config"] not in configs:
                configs.append(row["config"])

    by_target_config = {
        target: {row["config"]: row for row in rows}
        for target, rows in rows_by_target.items()
    }
    targets = list(rows_by_target.keys())

    status_order = {"attention": 0, "watch": 1, "missing": 2, "improved": 3, "within-noise": 4}
    status_icon = {
        "attention": "🟠",
        "watch": "🟡",
        "missing": "⚪",
        "improved": "🟢",
        "within-noise": "✅",
    }

    combined = []
    for config in configs:
        target_rows = {target: by_target_config[target].get(config) for target in targets}
        statuses = {row["status"] for row in target_rows.values() if row is not None}
        if "attention" in statuses:
            status = "attention"
        elif "watch" in statuses:
            status = "watch"
        elif "missing" in statuses or any(row is None for row in target_rows.values()):
            status = "missing"
        elif "improved" in statuses:
            status = "improved"
        else:
            status = "within-noise"
        combined.append((config, status, target_rows))

    combined.sort(key=lambda item: status_order.get(item[1], 5))

    attention_count = sum(1 for _, status, _ in combined if status == "attention")
    watch_count = sum(1 for _, status, _ in combined if status == "watch")
    if attention_count:
        headline = f"🟠 **{attention_count} config(s) worth a look**"
    elif watch_count:
        headline = f"🟡 **{watch_count} config(s) to watch**"
    else:
        headline = "✅ **All compared configs are within noise**"

    lines.append(headline)
    lines.append("")
    lines.append(f"Baseline `{commit1}` → Comparison `{commit2}`")
    lines.append("")

    header = "| Status | Config | " + " | ".join(f"{target} Δ" for target in targets) + " |"
    divider = "|:---:|---|" + "|".join("---:" for _ in targets) + "|"
    lines.append(header)
    lines.append(divider)
    for config, status, target_rows in combined:
        deltas = []
        for target in targets:
            row = target_rows[target]
            if row is None or row["baseline"] is None:
                deltas.append("missing")
            else:
                deltas.append(f"{row['pct']:+.1f}%")
        lines.append(
            f"| {status_icon[status]} | {config} | " + " | ".join(deltas) + " |"
        )

    lines.append("")
    lines.append("<details>")
    lines.append(f"<summary>Details ({len(configs)} configs, {len(targets)} targets)</summary>")
    lines.append("")
    lines.append(
        "| Target | Config | Baseline (median [min–max]) | Comparison (median [min–max]) | Change | "
        "Samples (base/comp) | Upload Δ | Download Δ | Breakdown |"
    )
    lines.append("|---|---|---:|---:|---:|---:|---:|---:|---|")
    for config, _, target_rows in combined:
        for target in targets:
            row = target_rows[target]
            if row is None:
                lines.append(f"| {target} | {config} | — | — | missing | — | — | — | — |")
                continue
            if row["baseline"] is None:
                lines.append(f"| {target} | {config} | — | — | missing | — | — | — | — |")
                continue
            samples = f"{row['baseline']['n']}/{row['comparison']['n']}"
            lines.append(
                f"| {target} | {config} | {format_range(row['baseline'])} | "
                f"{format_range(row['comparison'])} | {row['pct']:+.1f}% | {samples} | "
                f"{row['upload_delta']} | {row['download_delta']} | {row['details']} |"
            )
    lines.append("")
    lines.append("</details>")
    lines.append("")
    lines.append(
        "_No automatic failure: differences are shown for committer review. "
        "🟠 attention · 🟡 watch · ✅ within noise · 🟢 faster · ⚪ missing._"
    )
    lines.append("")
    return "\n".join(lines)


COMPACT_KEY_COLUMNS = [
    "group",
    "name",
    "latency",
    "bandwidth",
    "upload_size",
    "download_size",
    "defer_decryption",
]

COMPACT_COLUMNS = [
    ("1.2", "mpc"),
    ("1.2", "proxy"),
    ("1.3", "mpc"),
    ("1.3", "proxy"),
]

STATUS_ICON = {
    "attention": "🟠",
    "watch": "🟡",
    "missing": "⚪",
    "improved": "🟢",
    "within-noise": "✅",
}


def _norm_value(value):
    if value is None:
        return None
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return round(float(value), 6)
    return value


def compact_identity(row):
    key_values = row.get("key_values") or {}
    return tuple(
        (col, _norm_value(key_values.get(col)))
        for col in COMPACT_KEY_COLUMNS
        if col in key_values
    )


def format_param(col, value):
    value = _norm_value(value)
    if value is None:
        return ""
    if col == "bandwidth":
        return f"{int(round(value))} Mbps"
    if col == "latency":
        return f"{int(round(value))} ms"
    if col == "upload_size":
        return f"{int(round(value)) / 1024:g}KB↑"
    if col == "download_size":
        return f"{int(round(value)) / 1024:g}KB↓"
    if col == "defer_decryption":
        return "deferred" if value else "no deferred"
    return str(value)


def config_description(row):
    key_values = row.get("key_values") or {}
    parts = []
    bandwidth = _norm_value(key_values.get("bandwidth"))
    latency = _norm_value(key_values.get("latency"))
    upload_size = _norm_value(key_values.get("upload_size"))
    download_size = _norm_value(key_values.get("download_size"))
    if bandwidth is not None:
        parts.append(f"{int(round(bandwidth))} Mbps")
    if latency is not None:
        parts.append(f"{int(round(latency))} ms")
    if upload_size is not None and download_size is not None:
        parts.append(
            f"{int(round(upload_size)) / 1024:g}KB↑ "
            f"{int(round(download_size)) / 1024:g}KB↓"
        )
    return ", ".join(parts)


def combine_cell(native_row, wasm_row):
    statuses = []
    for row in (native_row, wasm_row):
        if row is None or row.get("baseline") is None:
            statuses.append("missing")
        else:
            statuses.append(row["status"])

    if "attention" in statuses:
        status = "attention"
    elif "watch" in statuses:
        status = "watch"
    elif "missing" in statuses:
        status = "missing"
    elif "improved" in statuses:
        status = "improved"
    else:
        status = "within-noise"

    def fmt_delta(row):
        if row is None or row.get("baseline") is None:
            return "missing"
        return f"{row['pct']:+.1f}%"

    native_text = fmt_delta(native_row)
    wasm_text = fmt_delta(wasm_row)
    if native_text == "missing" and wasm_text == "missing":
        return f"{STATUS_ICON[status]} missing"
    return f"{STATUS_ICON[status]} {native_text} ({wasm_text})"


def build_compact_report(artifacts_dir, configs, commit1, commit2):
    rows_by_combo = {
        (tls, mode, target): {}
        for tls, mode in COMPACT_COLUMNS
        for target in ("native", "wasm")
    }
    config_order = []
    samples = {}
    all_rows = []

    for config in configs:
        for tls in ("1.2", "1.3"):
            for mode in ("mpc", "proxy"):
                native_base = os.path.join(
                    artifacts_dir,
                    f"benchmark-native-tls{tls}",
                    f"commit1-native-{mode}-tls{tls}-{config}.csv",
                )
                native_comp = os.path.join(
                    artifacts_dir,
                    f"benchmark-native-tls{tls}",
                    f"commit2-native-{mode}-tls{tls}-{config}.csv",
                )
                wasm_base = os.path.join(
                    artifacts_dir,
                    f"benchmark-wasm-tls{tls}",
                    f"commit1-browser-{mode}-tls{tls}-{config}.csv",
                )
                wasm_comp = os.path.join(
                    artifacts_dir,
                    f"benchmark-wasm-tls{tls}",
                    f"commit2-browser-{mode}-tls{tls}-{config}.csv",
                )
                pair_rows = {
                    "native": analyze(load_csv(native_base), load_csv(native_comp)),
                    "wasm": analyze(load_csv(wasm_base), load_csv(wasm_comp)),
                }
                for target, rows in pair_rows.items():
                    mapping = rows_by_combo[(tls, mode, target)]
                    for row in rows:
                        identity = compact_identity(row)
                        mapping[identity] = row
                        all_rows.append(row)
                        if identity not in samples:
                            samples[identity] = row
                            config_order.append(identity)

    base_to_identities = {}
    for identity in config_order:
        base = samples[identity].get("config_base") or "unnamed"
        base_to_identities.setdefault(base, []).append(identity)

    def display_name(identity):
        base = samples[identity].get("config_base") or "unnamed"
        siblings = base_to_identities.get(base, [identity])
        if len(siblings) == 1:
            return base
        differing = []
        for col in (
            "bandwidth",
            "latency",
            "upload_size",
            "download_size",
            "defer_decryption",
        ):
            values = {
                _norm_value((samples[s].get("key_values") or {}).get(col))
                for s in siblings
            }
            if len(values) > 1:
                differing.append(col)
        key_values = samples[identity].get("key_values") or {}
        parts = []
        for col in differing:
            value = _norm_value(key_values.get(col))
            if value is not None:
                parts.append(format_param(col, value))
        if parts:
            return f"{base} ({', '.join(parts)})"
        return base

    lines = [
        "<!-- perf-sanity-report -->",
        "## Performance Regression Report",
        "",
        f"`{commit1[:9]}` → `{commit2[:9]}` · same-runner A/B · deltas: **Native (WASM)**",
        "",
    ]

    headers = []
    for tls, mode in COMPACT_COLUMNS:
        mode_name = "MPC" if mode == "mpc" else "Proxy"
        headers.append(f"{mode_name} TLS {tls}")
    lines.append("| Config | " + " | ".join(headers) + " |")
    lines.append("|---|" + "|".join("---:" for _ in headers) + "|")

    for identity in config_order:
        cells = []
        for tls, mode in COMPACT_COLUMNS:
            native_row = rows_by_combo[(tls, mode, "native")].get(identity)
            wasm_row = rows_by_combo[(tls, mode, "wasm")].get(identity)
            cells.append(combine_cell(native_row, wasm_row))
        lines.append(f"| {display_name(identity)} | " + " | ".join(cells) + " |")

    lines.append("")
    lines.append("**Configs:**")
    for identity in config_order:
        desc = config_description(samples[identity])
        if desc:
            lines.append(f"- `{display_name(identity)}` — {desc}")
        else:
            lines.append(f"- `{display_name(identity)}`")
    lines.append("")
    lines.append("✅ within noise · 🟢 faster · 🟡 watch · 🟠 attention · ⚪ missing")
    lines.append("")
    lines.append("<details>")
    lines.append("<summary>Details (all configs)</summary>")
    lines.append("")
    lines.append(
        "| Config | Mode | TLS | Target | Baseline (median [min–max]) | "
        "Comparison (median [min–max]) | Change | Upload Δ | Download Δ | Breakdown |"
    )
    lines.append("|---|---|---:|---|---:|---:|---:|---:|---:|---|")
    for identity in config_order:
        name = display_name(identity)
        for tls, mode in COMPACT_COLUMNS:
            mode_name = "MPC" if mode == "mpc" else "Proxy"
            for target in ("native", "wasm"):
                target_name = "Native" if target == "native" else "WASM"
                row = rows_by_combo[(tls, mode, target)].get(identity)
                if row is None or row.get("baseline") is None:
                    lines.append(
                        f"| {name} | {mode_name} | {tls} | {target_name} | — | — | missing | — | — | — |"
                    )
                    continue
                pct = f"{row['pct']:+.1f}%"
                lines.append(
                    f"| {name} | {mode_name} | {tls} | {target_name} | "
                    f"{format_range(row['baseline'])} | {format_range(row['comparison'])} | "
                    f"{pct} | {row['upload_delta'] or '—'} | {row['download_delta'] or '—'} | "
                    f"{row['details'] or '—'} |"
                )
    lines.append("")
    lines.append("</details>")
    lines.append("")
    return "\n".join(lines), all_rows


def main():
    args = parse_args()
    if args.artifacts_dir:
        configs = [c.strip() for c in args.configs.split(",") if c.strip()]
        report, rows = build_compact_report(
            args.artifacts_dir, configs, args.commit1, args.commit2
        )
        if args.report:
            with open(args.report, "w", encoding="utf-8") as f:
                f.write(report)
        else:
            print(report)
        summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_file:
            with open(summary_file, "a", encoding="utf-8") as f:
                f.write(report)
        has_attention = any(r["status"] == "attention" for r in rows)
        if args.strict and has_attention:
            sys.exit(1)
        sys.exit(0)

    if not args.baseline or not args.comparison:
        print("::error::baseline and comparison CSV paths are required", file=sys.stderr)
        sys.exit(2)

    df1 = load_csv(args.baseline)
    df2 = load_csv(args.comparison)
    rows_native = analyze(df1, df2)
    if args.wasm_baseline and args.wasm_comparison:
        wasm_base = load_csv(args.wasm_baseline)
        wasm_comp = load_csv(args.wasm_comparison)
        rows_wasm = analyze(wasm_base, wasm_comp)
        report = write_combined_section(
            {"Native": rows_native, "WASM": rows_wasm},
            args.commit1,
            args.commit2,
            args.section,
        )
        rows = rows_native + rows_wasm
    else:
        report = write_section(rows_native, args.commit1, args.commit2, args.section)
        rows = rows_native

    if args.report:
        with open(args.report, "a", encoding="utf-8") as f:
            f.write(report)
    else:
        print(report)

    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as f:
            f.write(report)

    has_attention = any(r["status"] == "attention" for r in rows)
    if args.strict and has_attention:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
