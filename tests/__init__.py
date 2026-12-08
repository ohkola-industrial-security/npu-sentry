import os

# Never let the tests read the user's real ignore rules.
os.environ.setdefault("NPU_SENTRY_IGNORE", "/nonexistent/npu-sentry-test-ignore.yaml")
