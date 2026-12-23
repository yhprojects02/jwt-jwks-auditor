PORT ?= 8080

.PHONY: test run

test:
	php tests/run_tests.php

run:
	php -S 0.0.0.0:$(PORT) -t public public/index.php
