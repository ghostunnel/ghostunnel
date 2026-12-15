# SPIFFE Workload API Support Demo

This demo shows Ghostunnel using the SPIFFE Workload API to obtain X.509
identities and trusted CA roots for mutual TLS between a frontend and backend
service.

## Prerequisites

* `ghostunnel` binary from [Ghostunnel](https://github.com/ghostunnel/ghostunnel/releases/latest)
* `spire-server` and `spire-agent` binaries from [SPIRE](https://github.com/spiffe/spire/releases/latest)
* `socat`

The `unix/` scripts expect the binaries on `PATH`. The `windows/` scripts need
a bash shell and expect `ghostunnel.exe`, `spire-server.exe` and
`spire-agent.exe` in the `windows/` directory.

## Architecture

There are several processes involved in the demo:

* Frontend client that sends TCP data
* Frontend Ghostunnel that receives TCP data and forwards it to the backend
  Ghostunnel over SPIFFE-authenticated mutual TLS
* Backend Ghostunnel that receives TCP data over SPIFFE-authenticated mutual
  TLS and forwards it to the backend server
* Backend server that receives TCP data
* Frontend SPIRE agent that identifies the frontend Ghostunnel and issues it a
  frontend SPIFFE identity
* Backend SPIRE agent that identifies the backend Ghostunnel and issues it a
  backend SPIFFE identity
* SPIRE server that mints the identities and delivers them to agents according
  to workload registration

```
           TCP                         mTLS                         TCP
Frontend ------> Frontend Ghostunnel --------> Backend Ghostunnel ------> Backend
                         ^                            ^
                         |                            |
                         |                            |
                 Frontend SPIRE Agent          Backend SPIRE Agent
                         ^                            ^
                         |                            |
                         +                            +
                          \                          /
                           \                        /
                            +---- SPIRE Server ----+
```


## Steps

Run each step from the `unix/` or `windows/` directory. Steps 01-03 and 05-07
keep running, so give each its own terminal.

### Run SPIRE Server

```
$ ./01-run-spire-server.sh
```

### Run Backend SPIRE Agent

```
$ ./02-run-backend-agent.sh
```

### Run Frontend SPIRE Agent

```
$ ./03-run-frontend-agent.sh
```

### Register Frontend and Backend Ghostunnel Workloads

```
$ ./04-register-ghostunnel-workloads.sh
```

### Run Backend Ghostunnel

```
$ ./05-run-backend-ghostunnel.sh
```

### Run Frontend Ghostunnel

```
$ ./06-run-frontend-ghostunnel.sh
```

### Run Backend

```
$ ./07-run-backend.sh
```

### Send the Frontend Request

Run the following to send a request from the frontend.

```
$ ./08-send-frontend-request.sh
```

You should see the backend print out a message!
