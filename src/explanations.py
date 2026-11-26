
def explain_recommendation(reference_movie, recommended_movie):

    reasons = []

    # Find common genres
    reference_genres = set(reference_movie["genres_list"])
    recommended_genres = set(recommended_movie["genres_list"])

    common_genres = reference_genres.intersection(
        recommended_genres
    )

    if common_genres:
        reasons.append(
            "Shared genres: " + ", ".join(sorted(common_genres))
        )

    # Find common keywords
    reference_keywords = set(reference_movie["keywords_list"])
    recommended_keywords = set(recommended_movie["keywords_list"])

    common_keywords = reference_keywords.intersection(
        recommended_keywords
    )

    if common_keywords:
        reasons.append(
            "Shared themes: " + ", ".join(sorted(common_keywords)[:5])
        )

    # Similarity information
    similarity = recommended_movie.get("similarity_score", 0)

    reasons.append(
        f"Content similarity: {similarity:.2%}"
    )

    # Rating information
    reasons.append(
        f"Audience rating: {recommended_movie['vote_average']}/10"
    )

    return reasons


def explain_preference_recommendation(
    selected_genres,
    keywords,
    recommended_movie
):
    reasons = []

    movie_genres = set(recommended_movie["genres_list"])

    matched_genres = movie_genres.intersection(
        selected_genres or []
    )

    if matched_genres:
        reasons.append(
            "Matched genres: " + ", ".join(sorted(matched_genres))
        )

    movie_keywords = {
        word.lower()
        for word in recommended_movie["keywords_list"]
    }

    requested_keywords = {
        word.strip().lower()
        for word in (keywords or "").split(",")
        if word.strip()
    }

    matched_keywords = movie_keywords.intersection(
        requested_keywords
    )

    if matched_keywords:
        reasons.append(
            "Matched themes: " + ", ".join(sorted(matched_keywords))
        )

    if not matched_genres and not matched_keywords:
        reasons.append(
            "Matched your overall content preference profile."
        )

    reasons.append(
        f"Content similarity: "
        f'{recommended_movie["similarity_score"]:.2%}'
    )

    reasons.append(
        f'Audience rating: {recommended_movie["vote_average"]}/10'
    )

    return reasons




if __name__ == "__main__":

    from src.preprocessing import load_and_preprocess_data
    from src.recommender import MovieRecommender
    from src.ranking import rank_movies

    movies = load_and_preprocess_data()

    recommender = MovieRecommender(movies)

    scores = recommender.get_similarity_scores("Avatar")

    ranked = rank_movies(
        movies,
        scores,
        selected_genres=["Action", "Science Fiction"],
        min_rating=6.0,
        min_year=2000,
        max_year=2020,
        max_runtime=90
    )

    reference = movies[
        movies["title"] == "Avatar"
    ].iloc[0]

    recommended = ranked[
        ranked["title"] == "Men in Black II"
    ].iloc[0]

    print("Recommendation explanation:")

    for reason in explain_recommendation(reference, recommended):
        print("-", reason)
