# Future storage and replication design

Status: design proposal, based on the exploration in November 2026. This is not
an implementation description or authorization to deploy anything. Existing
Registryless behavior and first-iteration constraints remain in `AGENTS.md`.

The proposed order of work is:

1. Extract a reusable multicast transfer engine.
2. Adapt Registryless's containerd distribution to that engine.
3. Add immutable file collections, exposed through CSI PVCs and optionally S3.
4. Add a separate mode for single-writer LVM volumes with asynchronous snapshots.

The first three serve container images, AI model weights, NumPy datasets, and
other large artifacts. The fourth supports mutable files with checkpoint-based
handoff. Neither design supplies a general active-active POSIX filesystem for
applications such as two Gitea instances writing the same repositories.

## 1. Shared multicast engine

### Responsibilities and boundaries

The engine transfers opaque bytes or ordered operation streams. It does not
interpret OCI manifests, filenames, S3 keys, or filesystem blocks. Adapters
provide stable sources, staging destinations, validation, and commit operations.

```text
Registry API -> containerd adapter --------+
CSI file volume / S3 -> artifact adapter --+-> shared transfer engine
Replicated LVM -> snapshot-stream adapter -+
```

Separate a reliable control plane from the bulk data plane:

- The control plane authorizes publications, resolves subscriptions, assigns
  generations, records commits and deletions, and tracks replica state.
- The data plane sends multicast slices, handles receiver feedback, repairs
  missing data, and reports progress. A final UDP packet is not a storage commit.

A logical source interface needs bounded range reads, or a retained spool for
streams. A logical destination needs receive, verify, durable-commit, and abort
operations. The adapter decides what a successful commit means.

### Identity and persistent metadata

Use distinct identities for distinct purposes:

| Identity | Meaning |
| --- | --- |
| Volume ID | Stable collection identity; shared by CSI, replicas, and optional bucket |
| Publication ID | An immutable artifact or checkpoint publication |
| Writer epoch | An ownership term; rejects messages from superseded publishers |
| Generation | A provisional transfer incarnation, changed on reset/replacement |
| Content digest | Identity/integrity of completed bytes or a transfer manifest |
| Checkpoint and parent | Lineage for incremental snapshot replication |

Persist a controller catalogue and a local journal. Before sending success,
record the operation according to the adapter's durability contract. Use
idempotent IDs so a lost reply or agent restart does not create duplicate data.
The initial catalogue can have one fixed authority with durable storage and
fail-closed mutations when unavailable. Automatic authority failover requires
replicated control state and fencing; it is not supplied by multicast.

Each local volume replica needs a self-describing, versioned descriptor containing
the volume and cluster identities, original PVC UID, PV identity when known,
namespace/name, storage policy, and bucket mapping. Persist artifact manifests,
checkpoint lineage, and deletion records as well. Do not put credentials in these
descriptors. Keep metadata outside the application's writable data subtree, even
when it is stored on the same filesystem/LV.

Kubernetes API objects describe desired state. On-disk descriptors permit
inventory and recovery if that control-plane state is lost. Neither missing API
objects nor discovery of an old descriptor alone authorizes deletion or adoption.

### Replica selection and multicast groups

Subscriptions use Kubernetes-style label selectors and expressions. Resolve them
against eligible agents/nodes. Platform constraints belong to adapters: runnable
OCI images normally require an exact normalized platform; model files often do
not. Do not make CPU architecture a universal property of the transfer engine.

Support two placement policies:

- All matching nodes: every eligible node should eventually receive the data.
- A replica count within matching nodes: maintain N durable copies on distinct
  nodes, with capacity and failure-domain constraints.

For three replicas, count the publisher as one copy. One multicast payload can
supply the other two receivers. The actual number of receivers may exceed the
minimum replication requirement. Prefer unicast when there is only one target
or multicast is unavailable; the transport choice must not change commit rules.

Allocate transfer sessions/groups from a configured administratively scoped
range, with explicit interface, advertised address, TTL, and rate limits. Reuse
the current route-based NIC selection. Session identity must disambiguate group
collisions and concurrent publishers. Node selectors control placement, not
confidentiality: plaintext multicast retains the trusted-host-network assumption.

Snapshot the target set when an operation explicitly waits for all current
targets. Future nodes join through reconciliation rather than extending an
existing operation forever. Long-lived placement policy continues independently.

### Data flow and loss recovery

Keep three units separate: a network packet, a bounded reassembly slice, and a
content/repair chunk. Packet sizing follows the path MTU; an initial native
implementation could retain the current 1200-byte payload. Slice and repair
chunk sizes are tunable and are not OCI layer or LVM extent sizes.

1. Announce an authorized transfer, source, generation, destination scope,
   expiry, and known size/digest or provisional-stream status.
2. Send packets for a bounded slice. Receivers track retained packets with a
   bitmap and keep bounded reassembly buffers.
3. Collect feedback, combine missing-packet requests, and retransmit missing
   packets once to the group where practical.
4. Drain assembled data in large writes. Never perform one containerd RPC or
   disk durability operation per UDP packet.
5. Use authenticated HTTP range/chunk retrieval for remaining gaps, reconnects,
   late joins, and receivers that fall outside the multicast window.
6. Verify the completed transfer and invoke the adapter's commit operation.
7. Send an authenticated acknowledgement for that exact publication/generation
   only after the adapter's durability requirements are met.

Distinguish packet receipt, retained staging data, verified data, and committed
replicas in both state and metrics. A packet dropped after receipt must not be
marked as retained for repair purposes. Repair missing ranges rather than
re-downloading everything after the first gap. Digest failure must permit a
bounded fresh repair attempt instead of permanently accepting a bad candidate.

Bound receiver lag and feedback work. A slow receiver may switch to HTTP
catch-up; it must not stall every other receiver indefinitely. It still cannot
be counted as a durable replica until it finishes. Optional FEC is a later
optimization, not a substitute for verification or commit acknowledgements.

### UDPcast compatibility

Evaluate stock `udp-sender` / `udp-receiver` subprocesses as the first transport
backend. UDPcast provides slice feedback/retransmission, optional FEC, and
stdin/stdout streaming. This avoids implementing its wire protocol immediately.
Allocate independent sessions as required; filesystem and volume identities
remain in our control plane. Stock tools transport our byte stream, not our
authorization or publication semantics.

The existing `RGLS` protocol is not UDPcast-compatible. A native implementation
borrowing its recovery algorithm must not be described as wire compatible.
UDPcast's mid-stream join option does not recover a missing file prefix, and its
async option disables receiver feedback. Start with feedback enabled. Account
for its GPL-2.0-or-later licensing when selecting or incorporating the backend.
[UDPcast documentation](https://www.udpcast.linux.lu/cmd.html),
[upstream project](https://www.udpcast.linux.lu/).

### Repair, restart, and garbage collection

Retain the stable source snapshots/files, or spool stream chunks, while they
are needed for repair. Preserve chunk indexes, identities, and received-state
maps across restarts. For an opaque send stream, retaining the encoded stream
is the simplest initial way to serve exact byte ranges; deterministic
regeneration is an optional optimization.

New agents reconcile committed manifests and obtain missing content from
authorized holders. Discovery of historical content is new functionality; the
current Registryless implementation does not supply it. Data retained only in
memory or only on an expired publisher lease is not a durable repair source.

For subset placement, copy, verify, and acknowledge a replacement before
evicting an existing required replica. Respect mounted revisions and available
capacity. Persist deletion tombstones so an offline node cannot resurrect an
artifact or volume when it returns. Retain enough deletion history, or require
a full authoritative resynchronization before admitting a stale node.

### Linux interfaces used by the engine

Go's networking/runtime may issue these calls through libraries. These are
required capabilities, not a requirement to hand-code every syscall.

| Interface | Use |
| --- | --- |
| `socket`, `bind`, `setsockopt` | UDP sockets, multicast membership/interface/TTL, receive buffers |
| `sendmsg`, `recvmsg` | Send/receive datagrams and ancillary interface information |
| `sendmmsg`, `recvmmsg` | Optional batching if profiling warrants native packet I/O |
| `openat` / `openat2`, `fstat` | Open and identify stable files within an authorized root |
| `pread`, `pwrite` | Range repair and staging data at logical offsets |
| `fsync` / `fdatasync` | Persist staging data and journals at commit boundaries |
| `renameat2`, directory `fsync` | Install records atomically and persist namespace changes |
| `unlinkat` | Reclaim abandoned staging data after lifecycle checks |

Use regular buffered I/O and sufficiently large buffers first. `splice` is an
optional stream optimization; checksumming, compression, and datagram framing
may require userspace access to bytes. Neither zero-copy I/O nor successful
`write` implies durable storage. Never acknowledge a durable commit solely
because a pipe reached EOF.

## 2. containerd adapter for Registryless

### Preserve the existing storage contract

Registryless remains an OCI registry backed by the host containerd `k8s.io`
store. Its adapter does not acquire a model PVC or introduce a second permanent
registry blob store. Keep namespace authorization, authenticated internal
transfers, host-network deployment, and platform checks. Existing OIDC, robot,
and ServiceAccount credential work is independent of this refactoring.

Current code couples `internal/multicast` to `internal/store`, registry metadata,
and platform groups. It publishes committed blobs while the overall image push
is progressing, rather than exposing arbitrary uncommitted containerd ingest
as a stable repair source. First extract transport without changing that
commit boundary. Pre-commit OCI streaming would be a separate enhancement.

### Source and destination operations

The source adapter obtains a containerd content reader and protects it with an
expiring, renewable transfer lease. It supplies engine range reads without
depending on permanent image pins.

The destination adapter:

1. Creates a containerd ingest writer under an expiring lease.
2. Accepts ordered, buffered data from the engine; reassembly occurs before
   entering the sequential containerd writer.
3. Commits against the OCI descriptor's expected size and SHA-256 digest.
4. Establishes repository ownership and manifest GC links.
5. Registers the completed image and, when configured, unpacks it.

Staging content stays leased until image references or the staging lifetime
take over. Renew leases while a legitimate long transfer is active. Failure
paths abort incomplete ingest and release resources. containerd and kubelet
continue to own image GC; no permanent pin labels are introduced.

For blobs, acknowledgement means verified content commit. For an image,
readiness additionally means dependencies are present, manifest/platform checks
passed, image records exist, and optional unpacking succeeded.

Preserve asynchronous push success by default and the optional final-manifest
barrier. The latter waits for a snapshot of current matching-platform peers;
future peers catch up separately. It does not prevent later image GC.

### Interfaces and limits

| Interface | Adapter use |
| --- | --- |
| containerd gRPC over its Unix socket | Content readers/writers, ingest commit/abort, leases, image records, unpack |
| Engine range-reader/destination interfaces | Bulk transfer without one containerd RPC per datagram |
| Existing authenticated HTTP endpoints | Upload forwarding, repair, image readiness |

Do not manipulate containerd's backing files directly to bypass its content
API or GC ownership. Durability is governed by containerd's API contract, not
by trying to `fsync` an unrelated file descriptor in the registry process.

General files and LVM streams must have independent size, quota, and lifetime
policies. Current Registryless defaults include a 2 GiB blob limit, a 16 GiB
configured maximum, ten-minute transfers, and one-hour leases. Those defaults
are unsuitable as universal limits for model collections or block devices.

## 3. Immutable file collections: CSI PVCs and optional S3 buckets

### One application directory, temporary names, and publication

Expose one ordinary local filesystem tree through the PVC. No FUSE and no
separate application-facing `incoming`/`published` directories are required.

```text
/data/model-v3.gguf.part   mutable, provisional, automatically streamed
/data/model-v3.gguf        final name, publication requested
```

For a multi-file model, a directory with a `.part` suffix identifies a
provisional revision. Renaming that directory publishes the complete bundle.
Files beneath a provisional ancestor remain provisional even if their own
names lack the suffix. Define and document this suffix convention precisely.

A publisher Job downloads and renames, then exits; it does not wait for
replication or run `artifactctl`. Ordinary download/checksum tools are enough.
The agent retains source data and work independently of the Job's lifetime.
Completion of the Job means the download finished and publication was
requested, not that all replicas are ready.

An example single-file producer is:

```sh
set -eu
wget -c -O /data/model-v3.gguf.part "$MODEL_URL"
mv /data/model-v3.gguf.part /data/model-v3.gguf
```

This illustrates the happy path, not a complete retry protocol. Reserve the
publication identity before writing, isolate attempts, and treat a retry of
the same committed digest as success. Do not overwrite an existing revision
with different content. `wget -c` assumes the existing bytes are a prefix of
the remote object; an expected checksum is needed to validate that assumption
when the remote source might have changed.
[Wget resume semantics](https://www.gnu.org/software/wget/manual/wget.html).

### Streaming mutable `.part` data

Watch creation and modification of provisional files. Read available ranges
into bounded chunks and multicast them while the download continues. Receiver
copies remain provisional and must not trigger independent publications.

There is one active publisher per transfer. Ownership is scoped to volume and
publication; unrelated files can have independent producers. Job retries or
rescheduling must acquire ownership before continuing on another node. A new
epoch prevents a superseded agent's updates from being accepted.

Each provisional chunk is identified by generation, logical offset, length,
and digest. Partial trailing chunks can be superseded; observed overwrites
require invalidation or a new generation. A simple initial implementation
resets the generation when an already-transmitted prefix changes.

On observed truncation, replacement, or cancellation, persist and distribute
invalidation of the old generation. Peers discard its provisional copies;
delayed packets cannot repopulate them. This does not delete an older committed
immutable artifact. A disconnected peer learns invalidation before rejoining
or serving the provisional generation.

The visible `.part` size on a receiver must describe a contiguous verified
prefix if it can be used for resume. Keep out-of-order chunks elsewhere until
the gap closes; sparse writes beyond a hole must not make `wget -c` skip missing
bytes. Preserve resume state across agent and downloader restarts.

Filesystem notifications are hints, not an exact operation log. Inotify may
coalesce events or overflow, and a truncate followed by rapid regrowth may not
be distinguishable from other writes. Reconcile by scanning and verifying
state. Do not claim immediate propagation of every truncate without write
interception. Final sealing and digest verification, not provisional tracking,
establish correctness. [Inotify semantics](https://man7.org/linux/man-pages/man7/inotify.7.html).

### Sealing, names, and readiness

A rename preserves open file descriptors and returns before a watcher can
react. On the publisher, a final name can therefore exist before acceptance.
Receivers should expose a final artifact only after verification and sealing.
Consumers always wait for daemon-owned readiness associated with the exact
revision/digest, not merely for a filename to exist.
[Rename semantics](https://man7.org/linux/man-pages/man2/rename.2.html).

Use fs-verity for published file contents. Enabling it requires a read-only
descriptor and no outstanding writable opens/mappings; a busy or unsupported
file cannot be accepted by a strict immutability class. It prevents later
writes, appends, and truncation and verifies reads, including mapped reads.
Its digest is not the ordinary SHA-256 digest of the file; keep those identities
separate. [fs-verity](https://docs.kernel.org/filesystems/fsverity.html).

Content immutability and namespace protection are separate. fs-verity permits
unlink/rename. In a shared writable parent, `chmod` and fs-verity alone do not
prevent replacing a final pathname. Strict final-name protection in the one-tree
layout needs immutable inode flags (`FS_IMMUTABLE_FL`, commonly `chattr +i`) on
accepted files and appropriate protection of completed bundle directories.
The daemon clears those flags for authorized cleanup; enabling/clearing them
requires `CAP_LINUX_IMMUTABLE`. Alternatively, offer daemon-owned read-only
publication views, but do not silently claim those permissions exist in the
shared writable tree. Consumer mounts are read-only in either case.
[Inode flags](https://man7.org/linux/man-pages/man2/FS_IOC_GETFLAGS.2const.html).

Document the asynchronous sealing window explicitly. Final names are immutable
after daemon acceptance, not synchronously at the producer's rename syscall.
No hostile-producer isolation guarantee is implied before acceptance. The
catalogue, metadata, and readiness records must remain daemon-controlled.

For bundles, record a manifest of required files, lengths, and digests. Mark the
revision ready only when all files are committed. Consumers must not start with
mixed weight shards, configuration, and tokenizer revisions. A bounded init
container wait on a protected readiness marker starts the application when
its own node is ready; it does not inspect publisher Job status. Where marker
projection into the mount is used, applications must not be able to forge it.

### File-related Linux interfaces

| Interface | Use |
| --- | --- |
| `inotify_init1`, `inotify_add_watch`, `read` | Detect create/modify/rename; recover overflow with scans |
| `openat2` with beneath/no-symlink resolution, `fstat` | Resolve authorized regular files and track inode identity |
| `pread`, `pwrite`, `ftruncate` | Read provisional chunks, assemble repairs, reset private staging |
| `lseek(SEEK_DATA/SEEK_HOLE)` | Preserve sparse ranges where supported; conservative reporting is allowed |
| `ioctl(FS_IOC_FIEMAP)` | Optional file extent enumeration, not a generic content-change detector |
| `fallocate` with punch-hole/keep-size | Recreate holes in regular-file staging where supported |
| `ioctl(FS_IOC_ENABLE_VERITY/FS_IOC_MEASURE_VERITY)` | Seal contents and query verity identity |
| `ioctl(FS_IOC_GETFLAGS/FS_IOC_SETFLAGS)` | Optional strict accepted-name protection and managed cleanup |
| `fsync` / `fdatasync`, `renameat2`, directory `fsync` | Persist bytes and atomically install durable publication metadata |
| `mount`, `umount2` | CSI bind mounts and read-only consumer views |

Filesystem extents can stay at the same physical address while their contents
change. FIEMAP alone cannot prove an arbitrary writable file is unchanged.
Use chunk digests for portable content deduplication and final verification.
Sparse-file APIs avoid transferring holes but do not by themselves detect
unchanged data. [FIEMAP](https://docs.kernel.org/filesystems/fiemap.html),
[SEEK_DATA/SEEK_HOLE](https://man7.org/linux/man-pages/man2/lseek.2.html).

### StorageClass and CSI lifecycle

Install the driver as platform infrastructure. Application Pods use PVCs and
remain restricted; only the CSI node plugin and storage agent receive narrowly
scoped host-path/mount permissions. The existing Registryless admission
exception is not automatically sufficient for mounting into kubelet paths.

A StorageClass could select this contract:

```yaml
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: multicast-artifacts
provisioner: artifacts.codemowers.io
parameters:
  s3.enabled: "true"
reclaimPolicy: Retain
volumeBindingMode: Immediate
```

These names and parameters are illustrative, not installed APIs. A PVC requests
filesystem storage and `ReadWriteMany`; its contract explicitly limits writes
to provisional publications. It is not suitable for arbitrary concurrent
mutation. The requested capacity is an enforced logical quota shared by both
interfaces; every full replica requires corresponding physical capacity.

The provisioner calls CSI `CreateVolume` with a name normally derived from the
PVC UID. The PV's API UID does not exist at that point. Return one stable volume
handle, optionally the supplied `pvc-<uid>` name, and map every node's local
replica to it. No extra `LogicalVolume` CR or second UUID is inherently required;
durable provisioning/recovery state still is.

Reuse the standard external-provisioner for PVC/PV reconciliation. Register
each node's CSI Unix socket with kubelet, initially through node-driver-registrar.
Registration can later be embedded. Control requests are gRPC/protobuf over
Unix sockets; file reads do not pass through either helper. The artifact
driver can declare `attachRequired: false` because it has no exclusive disk
attachment. [Provisioner](https://github.com/kubernetes-csi/external-provisioner),
[registrar](https://github.com/kubernetes-csi/node-driver-registrar),
[CSIDriver configuration](https://kubernetes-csi.github.io/docs/csi-driver-object.html).

CSI `NodePublishVolume` mounts a stable volume root promptly, including before
the producer has published anything. It must not wait for the very artifact
that the publisher Pod is supposed to create. Avoid bind-mounting a temporary
revision directory that will later be replaced, since the bind mount would
continue referencing the old directory. Consumer init containers handle waiting.

PV topology permits the eligible node pool, rather than permanently pinning
the collection to the first publisher. Driver registration is not an automatic
advertisement of per-volume replica contents. A newly selected node fetches
missing artifacts before local readiness. Preferring already-warm nodes is a
separate scheduling optimization; capacity and workload constraints still apply.

Deleting a Pod removes its mount/use reference, not the collection. `Delete`
reclaim policy initiates durable deletion across replicas. `Retain` preserves
an inspectable collection. Provide an explicit retained-volume cleanup operation
or opt-in PV-deletion policy rather than silently redefining Kubernetes Retain.

### Optional S3 exposure: one PVC, one bucket

When enabled by the StorageClass, provisioning exposes the volume as a bucket.
Use one immutable volume identity for its mounts, replica inventory, and bucket
mapping. Assign a valid S3 bucket name and publish the endpoint/name through
PVC metadata. Do not depend on PVC names being globally unique or valid bucket
names. Namespace authorization applies; exposure does not make a bucket public.

Map ordinary published paths to keys. Exclude `.part` data, incomplete uploads,
and daemon bookkeeping from normal listings and GETs. Filesystem publication
and object upload completion update the same authoritative catalogue and share
quota, retention, and replication. They need not create another full data copy.

The initial API subset is SigV4 authentication, PUT, GET/HEAD with range reads,
ListObjectsV2, and multipart initiate/upload/list/complete/abort. Immutable keys
reject different-content replacement; document this deviation from ordinary
overwriting S3 buckets. Same-content retries are idempotent.

Multipart parts can arrive out of order or replace an earlier part. Identify
part incarnations independently, stream them provisionally, and honor the exact
ordered part/ETag list on completion. Do not assume a multipart ETag is a whole
object SHA-256. Completion verifies and publishes the assembled object; abort
invalidates provisional state. [S3 multipart protocol](https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html).

After successful completion, an S3 GET landing on another agent must resolve the
committed catalogue entry and retrieve/proxy its bytes rather than return a
false 404 during catch-up. Filesystem consumers still wait for local readiness.
Define upload-success durability explicitly: local durable commit or a configured
replica threshold. Unlike a download Job's rename, S3 success is an API promise.

## 4. Asynchronously replicated LVM volumes

### Separate single-writer storage mode

This mode permits arbitrary mutable file contents, but only one active writer
node at a time. Use an appropriate single-node/RWOP CSI access contract, not the
artifact class's limited RWX semantics. Replica snapshots are inactive committed
checkpoints, not concurrently writable copies of a shared filesystem.

Keep node-local LVM thin pools independent. The same logical volume ID maps to
different local LV UUIDs and thin device IDs. LVM provides local snapshotting;
the replication controller supplies global checkpoint history and ownership.

For an attach-based ownership workflow, a separate CSI driver identity can use
ControllerPublish/Unpublish and the external-attacher. `attachRequired` belongs
to the CSIDriver, not an individual StorageClass, so it cannot simply differ
between classes of one driver. Another valid implementation gates ownership in
the node publish path, but must enforce the same single-writer guarantees.

### Copy-on-write and incremental differences

Immediately after a thin snapshot, the live LV and snapshot share physical
blocks. A live write to a shared block allocates a new block and changes only
the live mapping; the old snapshot retains its original bytes. Further writes
can occur in place while a block is exclusive. Another snapshot shares it again.
[Kernel thin provisioning](https://docs.kernel.org/admin-guide/device-mapper/thin-provisioning.html).

Retain immutable source checkpoints A and B in the same pool. `thin_delta`
compares their local mapping metadata, avoiding a full content comparison.
Read data through snapshot B at logical offsets. Never copy raw thin-pool
metadata or treat physical allocation addresses as portable between nodes.
Live pool metadata inspection requires a reserved metadata snapshot, while
the actual data snapshots must remain unchanged throughout extraction.
[thin_delta manual](https://github.com/jthornber/thin-provisioning-tools/blob/main/man8/thin_delta.txt).

| Source mapping difference | Transfer instruction |
| --- | --- |
| Same mapping in A and B | Nothing |
| Changed mapping | Data from B at the logical offset |
| Allocated only in B | New data |
| Allocated only in A | Unmap/zero the logical range |

These are thin-volume holes, not filesystem-aware free-space detection.
Deleted files can leave allocated thin blocks unless discards propagate.
Identical bytes rewritten to different blocks can be transferred again.

If the receiver has an exact unchanged A, apply the A-to-B delta without
checksumming or comparing all its existing data. Validate lineage first; a
snapshot label alone does not establish that contents are exact. Use hashes on
the transmitted chunks/manifest to verify delivery, independently of finding
changed blocks. Matching stream hashes do not detect an already-corrupt base;
scrubbing and base validation are separate integrity policies.

LVM LV UUIDs, pool-local thin IDs, and pool metadata transaction IDs do not
provide a cross-node replication generation. Assign checkpoints ourselves:

```text
volume_id:       pvc-<uid>
writer_epoch:    7
checkpoint:      42
parent:          41
logical_size:    <bytes>
stream_digest:   sha256:<digest>
clean_handoff:   false
```

The epoch identifies writer ownership; the checkpoint identifies a captured
state. A clean-handoff record additionally attests that the writer stopped
and the final state was committed. None of these replaces actual fencing.

### Existing transfer tooling

Evaluate LINBIT's `thin-send-recv` before writing a new extent-stream format.
It uses `lvs` for discovery, `dmsetup` to reserve/release metadata snapshots,
`thin_dump` for full transfers, and `thin_delta` for incrementals. Its binary
records carry logical-offset data and unmaps. Payload I/O uses seek/splice;
the receiver uses discard and zeroing ioctls, including handling unaligned
discard edges. The inspected receiver lacks an explicit destination `fsync`,
so a wrapper must establish durability before acknowledgement. It is GPLv3
software and not a complete distributed replication controller.
[Project](https://github.com/LINBIT/thin-send-recv),
[implementation](https://github.com/LINBIT/thin-send-recv/blob/master/thin_send_recv.c).

Conceptually:

```text
thin_send(local A, local B)
    -> retained stream chunks / multicast / repair
    -> thin_recv(private candidate cloned from receiver A)
```

Test installed tool versions, stream parsing, failed subprocesses, and interrupted
reception before adopting them. Gate every step on successful exit status.
The source snapshots and destination candidate are managed by our adapter.

An optional alternative is `dm-era` with `era_invalidate`: the kernel records
which blocks were written within numbered eras. Associate era boundaries with
stable data snapshots; dirty tracking alone does not supply stable bytes.
Avoid adding this layer when thin-snapshot metadata already supplies the diff.
[dm-era](https://docs.kernel.org/admin-guide/device-mapper/era.html).

If backing filesystem choice is open, Btrfs send/receive is another candidate
for filesystem volumes. It provides native full/incremental streams and requires
unchanged read-only parent snapshots. This is an alternative backend, not a
requirement to replace LVM. [Btrfs send](https://btrfs.readthedocs.io/en/latest/btrfs-send.html).

### Replica application and three-copy synchronization

The initial full copy starts from an appropriately sized, known-empty receiver
volume, or a stream which explicitly defines every omitted range. Subsequent
copies require the exact committed parent. If a parent is missing, use a full
transfer or a delta from another retained common checkpoint.

1. Retain the receiver's committed parent snapshot read-only.
2. Create a private writable thin clone of it.
3. Verify volume ID, epoch, parent checkpoint, logical size, record bounds,
   and transfer integrity before/while applying records.
4. Apply writes at logical offsets and unmap/zero removed ranges. A discard
   cannot be treated as zeroing unless that guarantee holds for the target;
   handle granularity differences and preserve exact logical contents.
5. Flush the destination and persist the commit record and local LV mapping.
6. Make the candidate a retained read-only checkpoint and acknowledge it.

Do not mount or promote a half-applied candidate. On interruption, discard it
and retry from the parent initially; resumable record application is a later
optimization. Keep the previously committed parent available until safe GC.

With three copies, the active writer multicasts the same A-to-B stream to two
replicas. Each independently verifies, applies, and acknowledges B. A lagging
replica is explicitly stale and can catch up over HTTP. A required-replica
threshold may block handoff completion; do not label a stale node safe merely
because it has an LV with the same name.

### Graceful handoff and unexpected failure

During normal operation, periodic stable snapshots pre-copy recent changes.
These are generally crash-consistent unless the application is also quiesced.
Filesystem freezing flushes kernel filesystem state; it does not flush unknown
application buffers or coordinate several volumes into one application transaction.
[Filesystem freezing](https://man7.org/linux/man-pages/man8/fsfreeze.8.html).

For a graceful move:

1. Record a draining writer state and stop admitting new writers.
2. Stop all volume-writing containers and confirm all writer mounts are gone.
   A single Pod exit is insufficient if other mounts still write the volume.
3. Cleanly unmount, flush, and capture the final immutable checkpoint.
4. Multicast the final delta and obtain durable commits from the required targets.
5. Persist the clean handoff with its exact checkpoint and eligible replica set.
6. Release old ownership and grant a new writer epoch on a node with that checkpoint.
7. Create a writable clone there and mount it for the replacement Pod.

Normal CSI unpublish/unstage provides lifecycle integration, not an unconditional
guarantee that shutdown occurred. Keep handoff progress persistent and asynchronous
after local unmount; the replacement's attach/mount gate waits for safe ownership
and data rather than treating Pod API deletion as completion. Scheduler placement
may happen earlier; application startup must remain blocked until the gate passes.

Power loss, partition, force deletion, and lost kubelet callbacks may prevent the
final checkpoint. Do not synthesize a clean record. Strict policy blocks promotion
until the source is recovered or fenced; an explicit recovery policy can promote
the last committed replica with acknowledged data-loss risk. Local application
`fsync` does not mean remote replication. Zero-RPO crash failover requires a
synchronous replication mode beyond this proposal.

Lease expiry, Pod deletion, and a higher epoch in a catalogue do not physically
stop an isolated node writing its local disk. Automatic failover requires a proven
self-fencing mechanism or external fencing. Without it, require an explicit
operator recovery action. [Forced Pod termination](https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/#forced-pod-termination).

### LVM and Linux interfaces

Use LVM CLI JSON reporting and checked subprocess execution initially. LVM owns
its metadata; do not concurrently manage the same pool behind its back. Command
names are not syscalls, and `thin_delta` is a userspace metadata reader rather
than a kernel "diff two snapshots" operation.

| Interface | Use |
| --- | --- |
| `execve` through a subprocess library | Run `lvs`, `lvcreate`, `lvchange`, `lvremove`, `lvresize`, `dmsetup`, and thin tools |
| `lvcreate --snapshot`, `lvchange` | Manage stable checkpoints and writable candidates; CLI operations |
| `dmsetup message ... reserve_metadata_snap/release_metadata_snap` | Safely inspect a live thin pool's metadata; CLI operations |
| `ioctl(DM_TARGET_MSG)` on `/dev/mapper/control` | Underlying device-mapper message interface; direct use optional, normally delegated to `dmsetup` |
| `open`, `fstat`, `ioctl(BLKGETSIZE64)` | Open block devices and validate type/size |
| `pread` / `pwrite`, or `lseek` plus stream I/O | Read changed logical ranges and apply data to private candidates |
| `splice`, `pipe2` | Optional payload streaming, as used by `thin-send-recv` |
| `ioctl(BLKDISCARD)`, `ioctl(BLKZEROOUT)` | Apply removed mappings with correct zero/read semantics |
| `flock` | Local exclusion for metadata inspection; not a distributed writer lock |
| `fsync` on destination device and metadata files | Durable candidate completion before replica acknowledgement |
| `ioctl(FIFREEZE/FITHAW)` | Optional explicit filesystem quiescence for mounted checkpoints; coordinate with LVM's snapshot handling |
| `mount`, `umount2` | CSI writer mounts and confirmed clean unmount during graceful handoff |

The device-mapper message ioctl is defined in the
[Linux UAPI header](https://github.com/torvalds/linux/blob/master/include/uapi/linux/dm-ioctl.h).

`O_DIRECT` is optional and requires alignment handling; it is not a substitute
for flush/durability. No custom kernel module is required for this design.
Read block bytes through the LV's logical device, not physical thin-pool offsets.

### Lifecycle and recovery requirements

Persist checkpoint manifests, replica mappings, writer ownership, and pending
deletions before claiming success. Store compact ownership identity in LVM tags
where useful, plus a protected descriptor/journal outside the application's
writable subtree. Raw-block volumes need external metadata because they have
no driver-owned filesystem directory.

Restart inventory must reconcile actual LVs against durable records and surface
orphans for review. Retain enough metadata to recover after a lost response,
reprovisioned host, or deleted PV. Standard Retain semantics preserve data;
deletion and adoption require explicit policy. Rebalancing follows copy,
verify, acknowledge, then retire, while never removing the last required copy
or a checkpoint still needed by an active transfer.

## Validation and implementation sequence

Build the multicast engine first and prove it independently of storage APIs.
Port containerd next, add file/S3 volumes, then prototype LVM replication on
isolated disposable thin pools. Do not test against production containerd or
production volume groups, and do not automatically deploy to a cluster.

Required validation includes:

- Packet loss, duplicates, reordering, corrupted chunks, feedback overload,
  bounded memory, slow disks, and HTTP fallback.
- Three-node delivery, selector changes, late joins, and capacity exhaustion.
- Restart at every stage, lost acknowledgements, replayed generations, and
  an offline node returning after deletion.
- Existing containerd digest, authorization, forwarding, lease, GC-link,
  platform, registration, and unpack behavior.
- File resume after Job restart/rescheduling, observed truncate/reset,
  same-size overwrite, rename with a writable descriptor still open, watcher
  overflow, sparse files, and final verification after speculative corruption.
- Rejection of writes/appends/truncation after acceptance, final-name protection,
  protected readiness, and unsupported verity/immutable-flag backing storage.
- Real model read-only `mmap`, multi-file bundle readiness, and revision retention
  across consumer rollouts.
- Multipart part replacement, abort, idempotent completion, quotas, authorization,
  listing, and cross-agent reads after successful S3 publication.
- Full and incremental LVM reconstruction, missing/wrong parents, holes/discards,
  different pool chunk sizes, interrupted receive, flush failures, and lost commit
  replies. Compare complete logical devices in tests even though production
  incremental replication does not scan unchanged data.
- Graceful handoff, node crash before the final checkpoint, blocked promotion,
  fencing, stale replicas, and recovery with an explicitly selected older checkpoint.

Open implementation choices are the transport backend, controller catalogue
storage/HA, file quota backend, exact readiness projection, strict namespace
protection support, replica-count versus all-node defaults, and the fencing
mechanism. These must be resolved before their corresponding guarantees are
advertised by a StorageClass.
