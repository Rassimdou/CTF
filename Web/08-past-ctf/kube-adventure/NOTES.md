# Kube Adventure — CTF (live)
Target: https://loadtester-b40bd064e3a94e6fbafe.kit.sasc.tf:443
Hint: "Finally, we decided to use flagger!!! Whew, our startup is so niche"
Flag format: kaspersky{}
Rules: don't attack infra, no public writeup search for this chal.

## Progress log

### Recon (confirmed)
- GET / -> 400 empty; POST / with JSON -> "metadata not found in payload"
- /healthz 200 OK, /gate/approve 200 OK, /gate/halt 403 Forbidden
=> Target IS fluxcd flagger-loadtester (cmd/loadtester). Task runner runs metadata.cmd.

### RCE (confirmed)
POST / {"name":"a","namespace":"b","metadata":{"type":"bash","cmd":"<CMD>","returnCmdOutput":"true"}}
-> 200 with stdout in body. uid=100(app), pod flagger-loadtester-fd4ff8b95-blz9m
Helper: ./rce.sh 'cmd'
NOTE: unknown metadata.type crashes the pod (503) - avoid.

### Cluster
- k8s v1.33.13. API 10.96.0.1:443 reachable. anonymous FORBIDDEN for /api,/apis.
- No SA token mounted (automount off). kubectl/helm present but no creds.
- Need: a token or anon-allowed path. Path = get creds -> talk to API -> find flag secret.

### Cluster map (via kube-state-metrics 10.244.0.5:8080/metrics)
NS: artifact-system(registry), rollout-state(redis host-net node:6379 NOAUTH, rollout-observer), observability(ksm), release-system(us + bootstrap job), kube-system.
Node: edge-site-2afafda0, host 10.0.2.15. Node exposes 6443 apiserver, 10250 kubelet(auth), 5000 registry(anon), 6379 redis(auth).
Registry ANON: edgerollout/{flagger-loadtester,installer,kube-state-metrics,node-recovery,redis,registry,rollout-observer}
LEAD: node-recovery image COPYs /opt/edgerollout/recovery/{README.txt,join.env,cluster-ca.crt} = node join creds!

### Creds chain obtained
- node-recovery img (anon registry) -> BOOTSTRAP_TOKEN n9dt6m.c6qldgjhffj5ld6d
- bootstrap token -> CSR (kubelet-client, CN=system:node:edge-site-2afafda0) AUTO-APPROVED -> node cert (/tmp/node.crt,node.key on pod)
- node cert -> read secret release-system/service-publisher-token -> SA service-publisher (create services in release-system ONLY)
- FLAG = redis key rollout:production:desired ; redis 10.244.0.1:6379 & svc redis-access 10.107.131.184 ; ACL creds on node hostPath (unreadable)
- rollout-observer (rollout-state) connects REDIS_HOST=10.250.0.10:6379, sends AUTH user pass, GET rollout:production:desired, loop 2s
- PLAN: CVE-2020-8554 externalIPs MITM: create svc in release-system selector=loadtester, externalIPs=[10.250.0.10], port6379->targetPort=listener; capture AUTH creds; use on real redis.

## SOLVED — kaspersky{0e01ff9d-b9ec-4c5f-82a6-91cb7d9c1fbf}
redis key rollout:production:flag (via captured creds rollout-reader:76d1...4a41)

### Full kill chain
1. Exposed fluxcd flagger-loadtester -> RCE via POST / {"metadata":{"type":"bash","cmd":"...","returnCmdOutput":"true"}}. Pod hardened (no SA token, caps dropped, ro-rootfs) so no breakout.
2. Pod-net recon -> node 10.244.0.1 runs anon registry :5000. Pull edgerollout/node-recovery image layer -> /opt/edgerollout/recovery/join.env = kubeadm BOOTSTRAP_TOKEN.
3. Bootstrap token (group system:bootstrappers:kubeadm:default-node-token) -> submit kubelet-client CSR (CN=system:node:<node>) -> AUTO-APPROVED -> node client cert.
4. Node authorizer -> read the one secret referenced by a pod on the node: release-system/service-publisher-token (SA service-publisher, RBAC = create services in release-system only).
5. rollout-observer polls redis at hardcoded 10.250.0.10:6379, AUTHs then GET rollout:production:desired.
6. CVE-2020-8554: as service-publisher create Service in release-system with externalIPs=[10.250.0.10], port6379->loadtester:6390 (socat capture). kube-proxy DNATs observer traffic to us -> capture AUTH user/pass in cleartext.
7. Reuse creds on real redis (10.244.0.1:6379) -> GET rollout:production:flag = FLAG. (rollout-reader ACL: GET on ~rollout:* only, no KEYS.)
