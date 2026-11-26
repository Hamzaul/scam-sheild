"""Presentation helpers for WatchWise (pure Python, no Streamlit import)."""
import html
import math

GENRE_ICONS = {
    "Action": "💥", "Adventure": "🧭", "Animation": "🎨", "Comedy": "😂",
    "Crime": "🕵️", "Documentary": "🎞️", "Drama": "🎭", "Family": "🏡",
    "Fantasy": "🧙", "History": "🏛️", "Horror": "👻", "Music": "🎵",
    "Mystery": "🔍", "Romance": "💕", "Science Fiction": "🚀",
    "Thriller": "😱", "War": "🎖️", "Western": "🤠", "TV Movie": "📺",
    "Foreign": "🌍",
}

EXAMPLES = [
    ("🚀 Space adventure", "space, alien, futuristic", ["Science Fiction"]),
    ("🏡 Feel-good family night", "friendship, family", ["Family", "Comedy"]),
    ("🕵️ Dark detective story", "detective, murder", ["Crime", "Thriller"]),
]


def _flat(markup):
    """Collapse indentation/blank lines so Markdown never treats HTML as code."""
    return "".join(line.strip() for line in markup.splitlines())


CSS = _flat("""
<style>
.block-container {padding-top: 2.2rem; max-width: 1180px;}
#MainMenu, footer {visibility: hidden;}
.ww-hero {padding: 1.6rem 1.8rem; border-radius: 20px; margin-bottom: 1.2rem;
  background: radial-gradient(circle at 15% 20%, rgba(255,75,110,.35), transparent 55%),
              radial-gradient(circle at 85% 80%, rgba(123,97,255,.35), transparent 55%),
              rgba(127,127,127,.08);
  border: 1px solid rgba(127,127,127,.22);}
.ww-hero h1 {margin: 0; font-size: 2.5rem; font-weight: 800; letter-spacing: -.5px;
  background: linear-gradient(90deg,#FF4B6E,#B47CFF); -webkit-background-clip: text;
  background-clip: text; color: transparent; padding: 0;}
.ww-hero p {margin: .35rem 0 0 0; opacity: .8; font-size: 1.02rem;}
.ww-stats {display: grid; grid-template-columns: repeat(4, 1fr); gap: .8rem; margin: .4rem 0 1.1rem 0;}
.ww-stat {border-radius: 14px; padding: .8rem 1rem; background: rgba(127,127,127,.09);
  border: 1px solid rgba(127,127,127,.2);}
.ww-stat b {display: block; font-size: 1.55rem; line-height: 1.2;}
.ww-stat span {font-size: .78rem; opacity: .7; text-transform: uppercase; letter-spacing: .6px;}
.ww-card {display: flex; gap: 1rem; padding: 1rem 1.1rem; margin-bottom: .9rem; border-radius: 18px;
  background: rgba(127,127,127,.08); border: 1px solid rgba(127,127,127,.22);
  transition: transform .15s ease, border-color .15s ease;}
.ww-card:hover {transform: translateY(-2px); border-color: rgba(255,75,110,.6);}
.ww-poster {flex: 0 0 74px; height: 104px; border-radius: 12px; display: flex; flex-direction: column;
  align-items: center; justify-content: center; font-size: 2rem; position: relative;}
.ww-rank {position: absolute; top: 5px; left: 7px; font-size: .72rem; font-weight: 700; opacity: .9;}
.ww-body {flex: 1; min-width: 0;}
.ww-title {font-size: 1.12rem; font-weight: 700; margin: 0; line-height: 1.25;}
.ww-meta {font-size: .82rem; opacity: .7; margin: .15rem 0 .45rem 0;}
.ww-pill {display: inline-block; font-size: .72rem; padding: .12rem .55rem; margin: 0 .3rem .3rem 0;
  border-radius: 999px; background: rgba(255,75,110,.16); border: 1px solid rgba(255,75,110,.35);}
.ww-pill.hit {background: rgba(80,200,140,.2); border-color: rgba(80,200,140,.5);}
.ww-over {font-size: .84rem; opacity: .78; margin: .2rem 0 .5rem 0; line-height: 1.4;}
.ww-bars {display: grid; grid-template-columns: 1fr 1fr; gap: .2rem 1rem; margin-top: .35rem;}
.ww-bar-label {font-size: .74rem; opacity: .75; display: flex; justify-content: space-between;}
.ww-bar {height: 7px; border-radius: 99px; background: rgba(127,127,127,.25); overflow: hidden;}
.ww-bar i {display: block; height: 100%; border-radius: 99px; background: linear-gradient(90deg,#FF4B6E,#B47CFF);}
.ww-fit {flex: 0 0 62px; text-align: center;}
.ww-ring {width: 56px; height: 56px; border-radius: 50%; display: flex; align-items: center;
  justify-content: center; font-weight: 800; font-size: .95rem;}
.ww-fit small {display: block; font-size: .66rem; opacity: .65; margin-top: 3px;}
.ww-card details {margin-top: .5rem; font-size: .83rem;}
.ww-card summary {cursor: pointer; opacity: .85; font-weight: 600;}
.ww-card ul {margin: .35rem 0 0 1.1rem; padding: 0;}
.ww-empty {text-align: center; padding: 2.2rem 1rem; border-radius: 18px;
  border: 1px dashed rgba(127,127,127,.4); background: rgba(127,127,127,.05);}
.ww-empty h3 {margin: 0 0 .3rem 0;}
@media (max-width: 760px) {.ww-stats {grid-template-columns: repeat(2, 1fr);} .ww-bars {grid-template-columns: 1fr;}}
</style>
""")


def hero_html():
    return _flat("""
    <div class="ww-hero">
      <h1>🎬 WatchWise</h1>
      <p>An explainable, constraint-aware movie discovery system. Pick a movie you
      love or describe your mood, set your limits, and see exactly why each title was chosen.</p>
    </div>
    """)


def stats_html(items):
    """items: list of (value, label)."""
    tiles = "".join(
        f'<div class="ww-stat"><b>{html.escape(str(v))}</b><span>{html.escape(l)}</span></div>'
        for v, l in items
    )
    return f'<div class="ww-stats">{tiles}</div>'


def _hue(genre):
    return sum(ord(c) for c in genre) * 37 % 360


def _bar(label, value_text, fraction):
    pct = max(0.0, min(1.0, fraction)) * 100
    return (f'<div><div class="ww-bar-label"><span>{html.escape(label)}</span>'
            f'<span>{html.escape(value_text)}</span></div>'
            f'<div class="ww-bar"><i style="width:{pct:.0f}%"></i></div></div>')


def movie_card_html(rank, movie, reasons, highlight_genres=None):
    highlight = set(highlight_genres or [])
    genres = list(movie["genres_list"])
    primary = genres[0] if genres else "Movie"
    hue = _hue(primary)
    icon = GENRE_ICONS.get(primary, "🎬")

    year = movie["release_year"]
    year_text = str(int(year)) if year == year else "Year n/a"
    runtime = movie["runtime"]
    runtime_text = f"{int(runtime)} min" if runtime and runtime == runtime else "runtime n/a"

    pills = "".join(
        f'<span class="ww-pill{" hit" if g in highlight else ""}">{html.escape(g)}</span>'
        for g in genres
    )

    overview = str(movie.get("overview", "") or "").strip()
    if len(overview) > 190:
        overview = overview[:187].rsplit(" ", 1)[0] + "…"
    overview_html = f'<div class="ww-over">{html.escape(overview)}</div>' if overview else ""

    fit = movie.get("final_score", 0.0)
    fit = 0.0 if fit != fit else fit
    fit_pct = int(round(fit * 100))
    ring = (f'background: conic-gradient(#FF4B6E {fit_pct * 3.6:.0f}deg, rgba(127,127,127,.25) 0);')

    sim = movie.get("similarity_score", 0.0)
    rating = movie["vote_average"]
    reasons_html = "".join(f"<li>{html.escape(r)}</li>" for r in reasons)
    votes = int(movie["vote_count"]) if movie["vote_count"] == movie["vote_count"] else 0

    return _flat(f"""
    <div class="ww-card">
      <div class="ww-poster" style="background: linear-gradient(145deg, hsl({hue},70%,42%), hsl({(hue + 50) % 360},70%,28%));">
        <span class="ww-rank">#{rank}</span>{icon}
      </div>
      <div class="ww-body">
        <p class="ww-title">{html.escape(str(movie["title"]))}</p>
        <div class="ww-meta">{year_text} · {runtime_text} · {votes:,} votes</div>
        <div>{pills}</div>
        {overview_html}
        <div class="ww-bars">
          {_bar("Audience rating", f"{rating:.1f}/10", rating / 10)}
          {_bar("Content similarity", f"{sim:.1%}", sim)}
        </div>
        <details><summary>Why recommended?</summary><ul>{reasons_html}</ul></details>
      </div>
      <div class="ww-fit">
        <div class="ww-ring" style="{ring}"><span style="background: var(--secondary-background-color, #171A23);
          border-radius:50%; width:44px; height:44px; display:flex; align-items:center; justify-content:center;">{fit_pct}</span></div>
        <small>overall fit</small>
      </div>
    </div>
    """)


def empty_state_html(title, message):
    return _flat(f'<div class="ww-empty"><h3>{html.escape(title)}</h3><p>{html.escape(message)}</p></div>')
