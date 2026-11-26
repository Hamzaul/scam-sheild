"""
WatchWise evaluation script.

Run from the project root:   python -m evaluation.run_evaluation

It measures system behaviour on the real TMDB 5000 dataset. WatchWise has no
ground-truth user preferences, so it does NOT report accuracy, precision,
recall or F1. Every number written to evaluation/results.json is measured.
"""
import json
import os
import platform
import statistics as stats
import time

import numpy as np
import pandas as pd
import sklearn
from sklearn.metrics.pairwise import cosine_similarity

from src.preprocessing import load_and_preprocess_data
from src.ranking import rank_movies
from src.recommender import MovieRecommender

OUT_DIR = os.path.dirname(os.path.abspath(__file__))

REFERENCES = [
    "Avatar", "The Dark Knight Rises", "Toy Story", "Titanic", "The Matrix",
    "Inception", "Frozen", "The Godfather", "Jurassic Park", "Spectre",
    "Interstellar", "The Lion King",
]

CONSTRAINED = dict(min_rating=6.0, min_year=2000, max_year=2020,
                   min_runtime=0, max_runtime=180)

PREFERENCE_CASES = [
    dict(name="P1", genres=["Science Fiction"], keywords="space, alien", **CONSTRAINED),
    dict(name="P2", genres=["Animation", "Family"], keywords="friendship, adventure", **CONSTRAINED),
    dict(name="P3", genres=["Crime", "Thriller"], keywords="detective, murder", **CONSTRAINED),
    dict(name="P4", genres=["Romance", "Comedy"], keywords="wedding, love", **CONSTRAINED),
    dict(name="P5", genres=["Horror"], keywords="haunted, ghost", **CONSTRAINED),
    dict(name="P6", genres=["War", "History"], keywords="world war ii, soldier", **CONSTRAINED),
    dict(name="P7", genres=["Fantasy", "Science Fiction", "Animation"], keywords="nature, environment, earth", **CONSTRAINED),
    dict(name="P8", genres=[], keywords="superhero, comic", **CONSTRAINED),
    dict(name="P9", genres=["Action"], keywords="", **CONSTRAINED),
    dict(name="P10", genres=["Documentary"], keywords="music", min_rating=7.0, min_year=2005, max_year=2015, min_runtime=60, max_runtime=120),
    dict(name="P11", genres=["Western", "Music"], keywords="", min_rating=8.0, min_year=2010, max_year=2020, min_runtime=0, max_runtime=180),
    dict(name="P12", genres=["Science Fiction"], keywords="xyzzyqwerty", **CONSTRAINED),
]


def jaccard(a, b):
    a, b = set(a), set(b)
    return len(a & b) / len(a | b) if (a | b) else 0.0


def satisfies(row, c, genres=None):
    ok = row["vote_average"] >= c["min_rating"]
    ok &= c["min_year"] <= row["release_year"] <= c["max_year"]
    ok &= c["min_runtime"] <= row["runtime"] <= c["max_runtime"]
    if genres:
        ok &= all(g in row["genres_list"] for g in genres)
    return bool(ok)


def similar_metrics(movies, rows, ref, c, n):
    """Metrics for one list of recommended rows against a reference movie."""
    if len(rows) == 0:
        return dict(returned=0, coverage=0.0)
    gj = [jaccard(ref["genres_list"], r["genres_list"]) for r in rows]
    kj = [jaccard(ref["keywords_list"], r["keywords_list"]) for r in rows]
    return dict(
        returned=len(rows),
        coverage=float(len(rows) == n),
        genre_jaccard=float(np.mean(gj)),
        keyword_jaccard=float(np.mean(kj)),
        share_ge1_genre=float(np.mean([g > 0 for g in gj])),
        share_ge1_keyword=float(np.mean([k > 0 for k in kj])),
        constraint_rate=float(np.mean([satisfies(r, c) for r in rows])),
        mean_vote_average=float(np.mean([r["vote_average"] for r in rows])),
        mean_cosine=float(np.mean([r["similarity_score"] for r in rows])),
    )


def mean_of(dicts, key):
    vals = [d[key] for d in dicts if key in d]
    return float(np.mean(vals)) if vals else None


def main():
    results = {}

    # ---------- environment ----------
    results["environment"] = dict(
        platform=platform.platform(), python=platform.python_version(),
        pandas=pd.__version__, numpy=np.__version__, scikit_learn=sklearn.__version__,
        cpu_count=os.cpu_count(),
    )

    # ---------- dataset + build time ----------
    load_t, build_t = [], []
    for _ in range(3):
        t = time.perf_counter(); movies = load_and_preprocess_data(); load_t.append(time.perf_counter() - t)
        t = time.perf_counter(); rec = MovieRecommender(movies); build_t.append(time.perf_counter() - t)

    results["dataset"] = dict(
        rows=int(len(movies)), columns=int(movies.shape[1]),
        tfidf_vocabulary=int(len(rec.vectorizer.vocabulary_)),
        tfidf_shape=list(rec.tfidf_matrix.shape),
        year_min=int(movies["release_year"].min()), year_max=int(movies["release_year"].max()),
        missing_release_year=int(movies["release_year"].isna().sum()),
        zero_runtime=int((movies["runtime"] == 0).sum()),
        zero_vote_count=int((movies["vote_count"] == 0).sum()),
        empty_overview=int((movies["overview"] == "").sum()),
        duplicate_titles=int(movies["title"].duplicated().sum()),
        distinct_genres=int(len({g for gs in movies["genres_list"] for g in gs})),
    )
    results["build_time_s"] = dict(load_mean=float(np.mean(load_t)), tfidf_mean=float(np.mean(build_t)))

    # ---------- similar-movies mode ----------
    sim_cases = []
    for scenario, cons in [("constrained", CONSTRAINED),
                           ("unconstrained", dict(min_rating=0.0, min_year=1900, max_year=2100, min_runtime=0, max_runtime=1000))]:
        for title in REFERENCES:
            scores = rec.get_similarity_scores(title)
            ref_idx = rec.title_to_index[title.lower()]
            ref = movies.iloc[ref_idx]
            ranked = rank_movies(movies, scores, exclude_index=ref_idx, **cons)

            # baseline: plain TF-IDF cosine ranking, no constraints, no rating adjustment
            order = [i for i in np.argsort(-scores) if i != ref_idx]
            base = movies.iloc[order[:10]].copy()
            base["similarity_score"] = scores[order[:10]]

            for n in (5, 10):
                top = ranked.head(n)
                rows = [r for _, r in top.iterrows()]
                brow = [r for _, r in base.head(n).iterrows()]
                sim_cases.append(dict(
                    scenario=scenario, reference=title, n=n,
                    eligible=int(len(ranked)),
                    watchwise=similar_metrics(movies, rows, ref, cons, n),
                    baseline=similar_metrics(movies, brow, ref, cons, n),
                ))

    summary_sim = {}
    for scenario in ("constrained", "unconstrained"):
        for n in (5, 10):
            sel = [c for c in sim_cases if c["scenario"] == scenario and c["n"] == n]
            summary_sim[f"{scenario}_top{n}"] = dict(
                test_cases=len(sel),
                eligible_mean=float(np.mean([c["eligible"] for c in sel])),
                watchwise={k: mean_of([c["watchwise"] for c in sel], k)
                           for k in ("coverage", "genre_jaccard", "keyword_jaccard", "share_ge1_genre",
                                     "share_ge1_keyword", "constraint_rate", "mean_vote_average", "mean_cosine")},
                baseline={k: mean_of([c["baseline"] for c in sel], k)
                          for k in ("coverage", "genre_jaccard", "keyword_jaccard", "share_ge1_genre",
                                    "share_ge1_keyword", "constraint_rate", "mean_vote_average", "mean_cosine")},
            )
    results["similar_mode"] = dict(summary=summary_sim, cases=sim_cases)

    # ---------- preference mode ----------
    pref_cases = []
    for case in PREFERENCE_CASES:
        genres, kw = case["genres"], case["keywords"]
        cons = {k: case[k] for k in ("min_rating", "min_year", "max_year", "min_runtime", "max_runtime")}
        if not genres and not kw.strip():
            continue
        scores = rec.get_preference_scores(selected_genres=genres, keywords=kw)
        if scores is None or scores.max() == 0:
            pref_cases.append(dict(name=case["name"], genres=genres, keywords=kw, constraints=cons,
                                   outcome="no vocabulary match", returned=0))
            continue
        ranked = rank_movies(movies, scores, selected_genres=genres, **cons)
        top = ranked.head(10)
        terms = [t.strip().lower() for t in kw.split(",") if t.strip()]
        rows = [r for _, r in top.iterrows()]
        entry = dict(name=case["name"], genres=genres, keywords=kw, constraints=cons,
                     eligible=int(len(ranked)), returned=len(rows),
                     outcome="empty" if len(rows) == 0 else "ok")
        if rows:
            entry.update(
                coverage_top10=float(len(rows) == 10),
                constraint_rate=float(np.mean([satisfies(r, cons, genres) for r in rows])),
                genre_match_rate=float(np.mean([all(g in r["genres_list"] for g in genres) for r in rows])) if genres else None,
                keyword_list_hit_rate=(float(np.mean([any(t in {k.lower() for k in r["keywords_list"]} for t in terms) for r in rows])) if terms else None),
                keyword_text_hit_rate=(float(np.mean([any(t in r["combined_features"].lower() for t in terms) for r in rows])) if terms else None),
                mean_vote_average=float(np.mean([r["vote_average"] for r in rows])),
                mean_cosine=float(np.mean([r["similarity_score"] for r in rows])),
            )
        pref_cases.append(entry)
    results["preference_mode"] = dict(cases=pref_cases)

    # ---------- response time ----------
    def time_query(fn, runs=50):
        fn()  # warm-up
        ts = []
        for _ in range(runs):
            t = time.perf_counter(); fn(); ts.append((time.perf_counter() - t) * 1000)
        ts.sort()
        return dict(runs=runs, mean_ms=float(np.mean(ts)), median_ms=float(stats.median(ts)),
                    p95_ms=float(ts[int(0.95 * (runs - 1))]), max_ms=float(ts[-1]))

    def q_similar(title):
        def fn():
            s = rec.get_similarity_scores(title)
            rank_movies(movies, s, exclude_index=rec.title_to_index[title.lower()], **CONSTRAINED).head(10)
        return fn

    def q_pref(genres, kw):
        def fn():
            s = rec.get_preference_scores(selected_genres=genres, keywords=kw)
            rank_movies(movies, s, selected_genres=genres, **CONSTRAINED).head(10)
        return fn

    timing = {"similar_mode": {t: time_query(q_similar(t)) for t in ("Avatar", "Toy Story", "The Godfather")},
              "preference_mode": {"P1": time_query(q_pref(["Science Fiction"], "space, alien")),
                                  "P2": time_query(q_pref(["Animation", "Family"], "friendship, adventure")),
                                  "P3": time_query(q_pref(["Crime", "Thriller"], "detective, murder"))}}
    timing["similar_mode_mean_ms"] = float(np.mean([v["mean_ms"] for v in timing["similar_mode"].values()]))
    timing["preference_mode_mean_ms"] = float(np.mean([v["mean_ms"] for v in timing["preference_mode"].values()]))
    results["response_time"] = timing

    with open(os.path.join(OUT_DIR, "results.json"), "w") as f:
        json.dump(results, f, indent=2)
    print("Saved evaluation/results.json")


if __name__ == "__main__":
    main()
