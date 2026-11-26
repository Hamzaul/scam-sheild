
from src.preprocessing import load_and_preprocess_data
from src.recommender import MovieRecommender
from src.ranking import rank_movies

# Load dataset
movies = load_and_preprocess_data()

# Initialize recommendation engine
recommender = MovieRecommender(movies)

# User preferences
selected_genres = ["Action", "Science Fiction"]
keywords = "space, alien, futuristic"

# Calculate preference similarity
scores = recommender.get_preference_scores(
    selected_genres=selected_genres,
    keywords=keywords
)

# Apply constraints and rank movies
ranked = rank_movies(
    movies,
    scores,
    selected_genres=selected_genres,
    min_rating=6.0,
    min_year=2000,
    max_year=2020,
    max_runtime=180
)

print("Preference-based recommendations:")
print("Total movies:", len(ranked))

print(
    ranked[
        [
            "title",
            "genres_text",
            "vote_average",
            "similarity_score",
            "final_score"
        ]
    ].head(10).to_string(index=False)
)
