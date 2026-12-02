Fixed

- DNS replies echo the client's own question-name case, so case-randomizing (0x20) clients accept answers from upstreams that change it.
