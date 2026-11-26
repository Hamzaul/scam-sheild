
import ast
import pandas as pd


DATA_PATH = "data/raw/tmdb_5000_movies.csv"


def extract_names(value):
    if pd.isna(value) or value == "":
        return []

    try:
        items = ast.literal_eval(value) if isinstance(value, str) else value

        if not isinstance(items, list):
            return []

        return [
            item["name"]
            for item in items
            if isinstance(item, dict) and "name" in item
        ]

    except (ValueError, SyntaxError, TypeError):
        return []


def load_and_preprocess_data(file_path=DATA_PATH):
    

    df = pd.read_csv(file_path)

    
    required_columns = [
        "title", "genres", "keywords", "overview",
        "release_date", "runtime", "vote_average",
        "vote_count", "popularity"
    ]

    missing_columns = [
        col for col in required_columns if col not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Dataset is missing required columns: {missing_columns}"
        )

    # Remove duplicate rows.
    df = df.drop_duplicates().copy()

    # Handle missing text.
    df["title"] = df["title"].fillna("Unknown")
    df["overview"] = df["overview"].fillna("")

    # Extract actual genre and keyword names.
    df["genres_list"] = df["genres"].apply(extract_names)
    df["keywords_list"] = df["keywords"].apply(extract_names)

    # Convert lists into searchable text.
    df["genres_text"] = df["genres_list"].apply(
        lambda items: " ".join(items)
    )

    df["keywords_text"] = df["keywords_list"].apply(
        lambda items: " ".join(items)
    )

    # Convert numeric columns safely.
    numeric_columns = [
        "runtime", "vote_average", "vote_count", "popularity"
    ]

    for col in numeric_columns:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    # Fill missing runtime with the dataset median.
    df["runtime"] = df["runtime"].fillna(df["runtime"].median())

    # Missing rating/count/popularity values are treated as zero.
    for col in ["vote_average", "vote_count", "popularity"]:
        df[col] = df[col].fillna(0)

    # Parse release dates and extract release year.
    df["release_date"] = pd.to_datetime(
        df["release_date"], errors="coerce"
    )

    df["release_year"] = df["release_date"].dt.year

    # Create the text used by the recommendation engine.
    df["combined_features"] = (
        df["genres_text"] + " " +
        df["keywords_text"] + " " +
        df["overview"].astype(str)
    ).str.strip()

    # Reset index after removing duplicates.
    df = df.reset_index(drop=True)

    return df


if __name__ == "__main__":
    movies = load_and_preprocess_data()

    print("Dataset shape:", movies.shape)
    print("\nFirst five movies:")
    print(
        movies[
            ["title", "genres_text", "keywords_text", "release_year"]
        ].head()
    )

    print("\nMissing values in important columns:")
    print(
        movies[
            ["title", "runtime", "vote_average", "combined_features"]
        ].isnull().sum()
    )
