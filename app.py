import pandas as pd
import streamlit as st

from src.explanations import explain_preference_recommendation, explain_recommendation
from src.ranking import rank_movies
from src.preprocessing import load_and_preprocess_data
from src.recommender import MovieRecommender
from src.ui import (CSS, EXAMPLES, empty_state_html, hero_html,
                    movie_card_html, stats_html)

st.set_page_config(page_title="WatchWise", page_icon="🎬", layout="wide")
st.markdown(CSS, unsafe_allow_html=True)


# ---------------------------------------------------------------- data/model
@st.cache_data(show_spinner="Loading movie catalogue…")
def load_movies():
    return load_and_preprocess_data()


@st.cache_resource(show_spinner="Building recommendation model…")
def load_recommender(_movies):
    return MovieRecommender(_movies)


movies = load_movies()
recommender = load_recommender(movies)

titles = sorted(movies["title"].dropna().unique())
all_genres = sorted({g for gs in movies["genres_list"] for g in gs})
year_lo, year_hi = int(movies["release_year"].min()), int(movies["release_year"].max())
runtime_hi = int(min(movies["runtime"].max(), 300))


# ------------------------------------------------------------- session state
defaults = {
    "mode": "Similar to a movie",
    "ref_movie": "Avatar" if "Avatar" in titles else titles[0],
    "kw": "",
    "genres": [],
    "min_rating": 6.0,
    "years": (2000, min(2017, year_hi)),
    "runtime": (0, 180),
    "top_n": 10,
}
for key, value in defaults.items():
    st.session_state.setdefault(key, value)


def apply_example(keywords, genres):
    st.session_state["mode"] = "Match my taste"
    st.session_state["kw"] = keywords
    st.session_state["genres"] = genres


def reset_filters():
    for key in ("genres", "min_rating", "years", "runtime", "top_n"):
        st.session_state[key] = defaults[key]


# ------------------------------------------------------------------- sidebar
with st.sidebar:
    st.markdown("### 🎛️ Discovery settings")
    mode = st.radio("How should we find movies?",
                    ["Similar to a movie", "Match my taste"], key="mode",
                    help="Similar: start from a film you like. Taste: describe genres and themes.")

    if mode == "Similar to a movie":
        st.selectbox("Reference movie", titles, key="ref_movie")
    else:
        st.text_input("Themes or keywords", key="kw",
                      placeholder="space, alien, futuristic",
                      help="Separate ideas with commas.")

    st.multiselect("Must include genres", all_genres, key="genres",
                   help="A movie must contain ALL selected genres.")

    with st.expander("Filters", expanded=True):
        st.slider("Minimum audience rating", 0.0, 10.0, step=0.5, key="min_rating")
        st.slider("Release year", year_lo, year_hi, key="years")
        st.slider("Runtime (minutes)", 0, runtime_hi, key="runtime")

    st.slider("Number of recommendations", 3, 20, key="top_n")
    st.button("↺ Reset filters", on_click=reset_filters, use_container_width=True)


# --------------------------------------------------------------------- header
st.markdown(hero_html(), unsafe_allow_html=True)
tab_results, tab_explore, tab_how = st.tabs(["✨ Recommendations", "📊 Explore the catalogue", "🧠 How it works"])


def run_recommendation():
    """Return (ranked, highlight_genres, explain_fn, warnings) or None when no input."""
    ss = st.session_state
    filters = dict(selected_genres=ss["genres"], min_rating=ss["min_rating"],
                   min_year=ss["years"][0], max_year=ss["years"][1],
                   min_runtime=ss["runtime"][0], max_runtime=ss["runtime"][1])
    warnings = []

    if ss["mode"] == "Similar to a movie":
        scores = recommender.get_similarity_scores(ss["ref_movie"])
        ref_index = recommender.title_to_index[ss["ref_movie"].lower()]
        reference = movies.iloc[ref_index]
        ranked = rank_movies(movies, scores, exclude_index=ref_index, **filters)
        return ranked, ss["genres"], (lambda row: explain_recommendation(reference, row)), warnings

    if not ss["genres"] and not ss["kw"].strip():
        return None
    warnings = [f"“{t}” isn’t in the catalogue vocabulary, so it was ignored."
                for t in recommender.unmatched_terms(ss["kw"])]
    scores = recommender.get_preference_scores(selected_genres=ss["genres"], keywords=ss["kw"])
    if scores is None:
        return None
    if scores.max() <= 0:
        return "nomatch"
    ranked = rank_movies(movies, scores, **filters)
    return ranked, ss["genres"], (lambda row: explain_preference_recommendation(ss["genres"], ss["kw"], row)), warnings


with tab_results:
    if st.session_state["mode"] == "Similar to a movie":
        st.markdown(f"#### Movies like **{st.session_state['ref_movie']}**")
    else:
        st.markdown("#### Tell us your mood — or try a quick idea")
        cols = st.columns(len(EXAMPLES))
        for col, (label, kw, gs) in zip(cols, EXAMPLES):
            col.button(label, on_click=apply_example, args=(kw, gs), use_container_width=True, key=f"ex_{label}")

    outcome = run_recommendation()

    if outcome is None:
        st.markdown(empty_state_html("Nothing to search yet 🍿",
                                     "Pick at least one genre or type a few keywords in the sidebar, "
                                     "or tap one of the ideas above."), unsafe_allow_html=True)
    elif outcome == "nomatch":
        st.markdown(empty_state_html("We couldn’t understand those keywords 🤔",
                                     "None of them appear in the catalogue. Try simpler words such as "
                                     "“space”, “love” or “detective”, or pick a genre."), unsafe_allow_html=True)
    else:
        ranked, highlight, explain, warnings = outcome
        for w in warnings:
            st.warning(w)

        if ranked.empty:
            st.markdown(empty_state_html("No movies match every filter 🎞️",
                                         "Try lowering the minimum rating, widening the year or runtime range, "
                                         "or removing a genre."), unsafe_allow_html=True)
        else:
            top_n = st.session_state["top_n"]
            sort_choice = st.radio("Sort by", ["Best overall fit", "Highest rated", "Newest"],
                                   horizontal=True, label_visibility="collapsed")
            shown = ranked.head(top_n).copy()
            if sort_choice == "Highest rated":
                shown = shown.sort_values("bayesian_rating", ascending=False)
            elif sort_choice == "Newest":
                shown = shown.sort_values("release_year", ascending=False)

            st.markdown(stats_html([
                (f"{len(ranked):,}", "Movies passed your filters"),
                (len(shown), "Shown below"),
                (f"{shown['vote_average'].mean():.1f}/10", "Average rating"),
                (f"{shown['similarity_score'].mean():.0%}", "Average content similarity"),
            ]), unsafe_allow_html=True)

            if len(ranked) < top_n:
                st.info(f"Only {len(ranked)} movie(s) satisfy all your filters, "
                        f"so fewer than the {top_n} requested are shown.")

            left, right = st.columns(2)
            for pos, (_, row) in enumerate(shown.iterrows(), start=1):
                target = left if pos % 2 else right
                target.markdown(movie_card_html(pos, row, explain(row), highlight),
                                unsafe_allow_html=True)

            export = shown[["title", "release_year", "runtime", "vote_average", "similarity_score", "final_score"]]
            st.download_button("⬇ Download these results (CSV)", export.to_csv(index=False).encode("utf-8"),
                               file_name="watchwise_recommendations.csv", mime="text/csv")


with tab_explore:
    st.markdown(stats_html([
        (f"{len(movies):,}", "Movies in catalogue"),
        (len(all_genres), "Genres"),
        (f"{year_lo}–{year_hi}", "Release years"),
        (f"{movies['vote_average'].mean():.1f}/10", "Mean rating"),
    ]), unsafe_allow_html=True)
    c1, c2 = st.columns(2)
    genre_counts = pd.Series([g for gs in movies["genres_list"] for g in gs]).value_counts()
    c1.markdown("**Movies per genre**")
    c1.bar_chart(genre_counts, color="#FF4B6E")
    decades = (movies["release_year"].dropna() // 10 * 10).astype(int).value_counts().sort_index()
    c2.markdown("**Movies per decade**")
    c2.bar_chart(decades, color="#B47CFF")



with tab_how:
    st.markdown("## How WatchWise Works")

    st.markdown("""
    **1. Understand the Movie**

    WatchWise uses a movie's story, genres, and themes to understand its content.

    **2. Find Similar Movies**

    It finds movies similar to your selected movie or matching your preferences.

    **3. Apply Your Filters**

    Choose your preferred genres, minimum rating, release year, and runtime.
    Only movies that meet your selected conditions are shown.

    **4. Rank the Results**

    Movies are ranked based on how closely they match your preferences
    and their audience ratings.

    **5. Explain the Recommendations**

    Each movie includes a *Why Recommended?* section explaining why it
    appears in your results, including matching genres, themes, and rating.
    """)

    st.divider()

    st.caption(
        "Note: Similarity and match scores help rank movies. "
        "They do not guarantee that you will like a movie."
    )
