"""sitecustomize.py: what run.py adds to each script's Python, which imports a module of this name before the script starts.

- It hides the Python packages that the machine has. The suite uses several when it finds them (zstandard, gmpy2, M2Crypto), and
  then runs other cases, or fails. Only the pinned ones, which come through PYTHONPATH, are left.
- It seeds `random`, and what the suite asks `random.SystemRandom` for, so the values that a script makes up are the same on
  every run. Keys are still random: they come from os.urandom.
- The cases are chosen with a generator of their own, so the choice does not hang on how many values came before it.
- KTLS_SHARD=I/K keeps every K-th case of a sample, from the I-th, so that several workers can share one script. A sample
  of cases is a list of (name, conversation) pairs, and no other sample is touched.
- KTLS_COUNT=1 prints how many cases there are to choose from, and stops there.
"""
import os
import random
import sys

sys.path[:] = [p for p in sys.path if not {"site-packages", "dist-packages"} & set(p.replace(os.sep, "/").split("/"))]

SEED = 20261228
random.seed(SEED)
random.SystemRandom = lambda: random.Random(SEED)
_sample = random.sample


def _cases(population):
    return bool(population) and all(isinstance(p, tuple) and len(p) == 2 and isinstance(p[0], str) for p in population)


def sample(population, k, **kwargs):
    if not _cases(population):
        return _sample(population, k, **kwargs)
    if os.environ.get("KTLS_COUNT"):
        print("COUNT: %d" % len(population), flush=True)
        os._exit(0)
    picked = random.Random(SEED).sample(population, k, **kwargs)
    index, count = (int(n) for n in os.environ.get("KTLS_SHARD", "0/1").split("/"))
    return picked[index::count]


random.sample = sample
