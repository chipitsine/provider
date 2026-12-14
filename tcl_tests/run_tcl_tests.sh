#!/bin/sh

# Run diagnostic (don't exit if it fails)
sh diagnostic.sh || true

# Run TCL tests with environment variables
sh runtest.sh
