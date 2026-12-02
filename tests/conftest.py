import os

# Never let a developer's real .env (API key, data dir) leak into the test run.
os.environ["AFTERSHOCK_NO_ENV_FILE"] = "1"
os.environ["AFTERSHOCK_BREADTH_CHECK"] = "0"  # no whole-repo git fetches in unit tests
