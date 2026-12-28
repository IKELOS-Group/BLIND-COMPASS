# Contributing to Blind Compass

For setup questions, use [Discussions](https://github.com/IKELOS-Group/BLIND-COMPASS/discussions). For a reproducible bug, use [Issues](https://github.com/IKELOS-Group/BLIND-COMPASS/issues). Route sensitive reports through [private reporting](SECURITY.md). Use synthetic examples and follow the [code of conduct](CODE_OF_CONDUCT.md).

## Propose a change

1. Discuss significant changes first. Fork the project on GitHub, keep the attribution and label your fork unofficial. Do not publish packages or container images.
2. Include a test or a short reproduction. For interface changes, include before and after screenshots with fictional data. For instructions, include the platform and the exact steps you tried.
3. Review the [contributor agreement](docs/contributor-agreement.md). The maintainer must record your explicit agreement before accepting code or documentation. Opening an issue does not require an agreement.
4. Open a pull request describing the outcome, tests and any remaining limitations. Maintainers integrate accepted application changes upstream before refreshing the release snapshot. Packaging and documentation changes stay in this repository.

## Local checks

Use Go 1.26, Make and Node.js 24 with npm. A C compiler is needed for the race detector.

```sh
make web
(cd web && npm test)
make test
make race
make build
```

The web build refreshes the files embedded in the executable. Include generated changes with their source. Ordinary tests use local peers. Leave optional live-provider tests off unless you understand what traffic they send.

## Preview the documentation

Use a Python 3.13 virtual environment in the project root. These commands build a local copy and serve it only on this machine.

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r docs/requirements.txt
./scripts/build-docs.sh
python3 -m http.server 8000 --bind 127.0.0.1 --directory site
```

Open http://127.0.0.1:8000 and press Ctrl+C in the terminal to stop the preview. The GitHub Pages workflow builds pull requests. Deployment is a separate manual action on the main branch.
