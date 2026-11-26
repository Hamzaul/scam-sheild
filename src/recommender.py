
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


class MovieRecommender:

    def __init__(self, movies):
        self.movies = movies.copy()

        self.vectorizer = TfidfVectorizer(
            stop_words="english",
            max_features=30000
        )

        self.tfidf_matrix = self.vectorizer.fit_transform(
            self.movies["combined_features"]
        )

        self.title_to_index = {}

        for index, title in enumerate(self.movies["title"]):
            self.title_to_index.setdefault(title.lower(), index)

    # Mode 1: Find movies similar to a reference movie
    def get_similarity_scores(self, movie_title):

        movie_title = movie_title.strip().lower()

        if movie_title not in self.title_to_index:
            return None

        movie_index = self.title_to_index[movie_title]

        scores = cosine_similarity(
            self.tfidf_matrix[movie_index],
            self.tfidf_matrix
        ).flatten()

        return scores

    # Mode 2: Discover movies from user preferences
    def get_preference_scores(self, selected_genres=None, keywords=None):

        query_parts = []

        if selected_genres:
            query_parts.extend(selected_genres)

        if keywords:
            query_parts.extend(keywords.split(","))

        # Remove empty terms
        query_parts = [
            term.strip()
            for term in query_parts
            if term.strip()
        ]

        if not query_parts:
            return None

        # Convert preferences into a TF-IDF query vector
        query = " ".join(query_parts)

        query_vector = self.vectorizer.transform([query])

        # Compare user preferences with every movie
        scores = cosine_similarity(
            query_vector,
            self.tfidf_matrix
        ).flatten()

        return scores

    # Helper for the UI: which typed keywords the model has never seen?
    def unmatched_terms(self, keywords):
        analyzer = self.vectorizer.build_analyzer()
        vocab = self.vectorizer.vocabulary_
        missing = []

        for term in (keywords or "").split(","):
            term = term.strip()
            if not term:
                continue
            tokens = analyzer(term)
            if not any(token in vocab for token in tokens):
                missing.append(term)

        return missing
