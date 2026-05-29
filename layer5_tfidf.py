# layer5_tfidf.py — PhishScan
# Layer 5: TF-IDF cosine similarity vs phishing and safe corpora

import re
import math
import numpy as np
from collections import Counter
from constants import PHISHING_CORPUS, SAFE_CORPUS


def _build_tfidf(corpus: list[str]):
    tokenized = [re.findall(r'\b\w+\b', doc.lower()) for doc in corpus]
    vocab     = sorted(set(w for doc in tokenized for w in doc))
    vocab_idx = {w: i for i, w in enumerate(vocab)}
    N         = len(tokenized)
    df        = Counter(w for doc in tokenized for w in set(doc))
    idf       = {w: math.log((N + 1) / (df[w] + 1)) + 1 for w in vocab}
    matrix    = []
    for tokens in tokenized:
        tf  = Counter(tokens)
        vec = np.zeros(len(vocab))
        for w, cnt in tf.items():
            if w in vocab_idx:
                vec[vocab_idx[w]] = (cnt / len(tokens)) * idf[w]
        norm = np.linalg.norm(vec)
        if norm > 0:
            vec /= norm
        matrix.append(vec)
    return matrix, vocab_idx, idf


_PHISH_VECS, _PVOCAB, _PIDF = _build_tfidf(PHISHING_CORPUS)
_SAFE_VECS,  _SVOCAB, _SIDF = _build_tfidf(SAFE_CORPUS)


def score_tfidf(text: str) -> tuple[int, list[str]]:
    try:
        tokens = re.findall(r'\b\w+\b', text.lower())
        if not tokens:
            return 0, []

        tf = Counter(tokens)

        vec = np.zeros(len(_PVOCAB))
        for w, cnt in tf.items():
            if w in _PVOCAB:
                vec[_PVOCAB[w]] = (cnt / len(tokens)) * _PIDF.get(w, 1.0)
        norm = np.linalg.norm(vec)
        if norm == 0:
            return 0, []
        vec /= norm
        phish_sim = max(float(np.dot(vec, cv)) for cv in _PHISH_VECS)

        svec = np.zeros(len(_SVOCAB))
        for w, cnt in tf.items():
            if w in _SVOCAB:
                svec[_SVOCAB[w]] = (cnt / len(tokens)) * _SIDF.get(w, 1.0)
        snorm = np.linalg.norm(svec)
        if snorm > 0:
            svec /= snorm
        safe_sim = max(float(np.dot(svec, sv)) for sv in _SAFE_VECS)

        net = phish_sim - safe_sim

        if   net >= 0.35: return 4, [f"Very high similarity to phishing patterns ({phish_sim*100:.0f}%)"]
        elif net >= 0.22: return 3, [f"High similarity to phishing patterns ({phish_sim*100:.0f}%)"]
        elif net >= 0.12: return 2, [f"Moderate similarity to phishing patterns ({phish_sim*100:.0f}%)"]
        elif net >= 0.05: return 1, [f"Low similarity to phishing patterns ({phish_sim*100:.0f}%)"]
        else:             return 0, []

    except Exception:
        return 0, []