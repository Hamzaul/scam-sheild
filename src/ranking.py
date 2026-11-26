
def filter_movies(
    movies,
    selected_genres=None,
    min_rating=0.0,
    min_year=None,
    max_year=None,
    min_runtime=None,
    max_runtime=None
):
    results = movies.copy()

    # 1. Genre filter (AND logic)
    if selected_genres:
        for genre in selected_genres:
            results = results[
                results["genres_list"].apply(
                    lambda genres: genre in genres
                )
            ]

    # 2. Rating filter
    results = results[
        results["vote_average"] >= min_rating
    ]

    # 3. Release year filter
    if min_year is not None:
        results = results[
            results["release_year"] >= min_year
        ]

    if max_year is not None:
        results = results[
            results["release_year"] <= max_year
        ]

    # 4. Runtime filter
    if min_runtime is not None:
        results = results[
            results["runtime"] >= min_runtime
        ]

    if max_runtime is not None:
        results = results[
            results["runtime"] <= max_runtime
        ]

    # Preserve original indexes for similarity-score mapping
    return results


def rank_movies(movies, similarity_scores, exclude_index=None, **filters):

    results = filter_movies(movies, **filters)

    # Drop the reference movie BEFORE normalising, otherwise its perfect
    # self-similarity (1.0) compresses the relevance scores of all others.
    if exclude_index is not None and exclude_index in results.index:
        results = results.drop(index=exclude_index)

    if results.empty:
        return results

    results = results.copy()

    # 1. Retrieve correct similarity scores
    results["similarity_score"] = similarity_scores[
        results.index.to_numpy()
    ]

    # 2. Bayesian rating
    global_mean = movies["vote_average"].mean()
    min_votes = 100

    v = results["vote_count"]
    R = results["vote_average"]
    C = global_mean
    m = min_votes

    results["bayesian_rating"] = (
        (v / (v + m)) * R +
        (m / (v + m)) * C
    )

    # 3. Normalize relevance score
    min_score = results["similarity_score"].min()
    max_score = results["similarity_score"].max()

    if max_score > min_score:
        results["relevance_score"] = (
            (results["similarity_score"] - min_score) /
            (max_score - min_score)
        )
    else:
        results["relevance_score"] = 1.0

    # 4. Normalize quality score
    results["quality_score"] = (
        results["bayesian_rating"] / 10
    )

    # 5. Calculate final weighted score
    results["final_score"] = (
        0.80 * results["relevance_score"] +
        0.20 * results["quality_score"]
    )

    return results.sort_values(
        by="final_score",
        ascending=False
    ).reset_index(drop=True)


if __name__ == "__main__":

    from src.preprocessing import load_and_preprocess_data
    from src.recommender import MovieRecommender

    movies = load_and_preprocess_data()

    recommender = MovieRecommender(movies)

    scores = recommender.get_similarity_scores("Avatar")

    if scores is None:
        print("Movie not found.")
    else:
        ranked = rank_movies(
            movies,
            scores,
            selected_genres=["Action", "Science Fiction"],
            min_rating=6.0,
            min_year=2000,
            max_year=2020,
            max_runtime=90
        )

        print("Ranked movies:", len(ranked))

        print(
            ranked[
                [
                    "title",
                    "vote_average",
                    "similarity_score",
                    "bayesian_rating",
                    "final_score"
                ]
            ].to_string(index=False)
        )
