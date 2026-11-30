"""Run every test with the built-in defaults, not the developer's .env.

A local .env may point at a paid model (LLM_PROVIDER=openai), turn the naive
mock off, or set an audit key and anchor file in the real data folder. Tests
must be free, offline and the same on every machine, so they ignore it.
"""
import os

os.environ["RMM_IGNORE_DOTENV"] = "1"
os.environ["LLM_PROVIDER"] = "mock"
