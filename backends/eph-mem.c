#include "qemu/osdep.h"
#include "qemu/aio.h"
#include "qemu/error-report.h"
#include "qemu/lockable.h"
#include "qemu/main-loop.h"
#include "qemu/mmap-alloc.h"
#include "qemu/timer.h"
#include "qemu/units.h"
#include "qemu/userfaultfd.h"
#include "qapi/qapi-commands-eph-mem.h"
#include "qapi/qapi-events-eph-mem.h"
#include "system/eph-mem.h"
#include "system/hostmem.h"
#include "system/ramblock.h"
#include "qapi/error.h"
#include "trace.h"

#include <poll.h>
#include <sys/ioctl.h>

typedef struct EphMemBHRevokeData {
    char *backend_path;
    uint64_t size;
} EphMemBHRevokeData;

#define MAX_PAGESIZE (2 * MiB)

static void *eph_mem_zero_page = NULL;
/*
 * Timestamp of when the revocation was sent, which is compared when memory is
 * returned. Having one variable assumes that only one revocation is in flight
 * at a time, which is a fine assumption for our use case.
 */
static int64_t eph_mem_revoke_sent_time_us = 0;

static int eph_mem_uffd_copy(int uffd_fd, void *dst_addr, void *src_addr,
        uint64_t length, uint64_t *copied)
{
    struct uffdio_copy uffd_copy = {0};

    uffd_copy.dst = (uintptr_t) dst_addr;
    uffd_copy.src = (uintptr_t) src_addr;
    uffd_copy.len = length;
    uffd_copy.mode = 0;

    if (ioctl(uffd_fd, UFFDIO_COPY, &uffd_copy)) {
        if (copied) {
            *copied = uffd_copy.copy;
        }
        return -errno;
    }

    return 0;
}

void eph_mem_revoke_memory(const char *backend_path, uint64_t size)
{
    static uint64_t next_id = 1;
    uint64_t id;

    if (size == 0) {
        return;
    }

    qatomic_set(&eph_mem_revoke_sent_time_us,
                qemu_clock_get_us(QEMU_CLOCK_REALTIME));

    id = qatomic_fetch_inc(&next_id);
    qapi_event_send_eph_mem_revoke(backend_path, size, id);
}

static bool eph_mem_is_initialized(HostMemoryBackend *backend)
{
    return backend->userfault_fd != -1 ||
           ebpf_fault_is_loaded(&backend->bpf_fault_ctx);
}

/*
 * Store in *present the number of bytes in the given range of the backend that
 * are present in the guest. Returns 0 on success or -errno on failure, in which
 * case *present is not modified.
 */
int eph_mem_count_present(HostMemoryBackend *backend, uint64_t offset,
    uint64_t length, uint64_t *present)
{
    RAMBlock *rb = backend->mr.ram_block;
    uint64_t count = 0;
    uint64_t page_size = qemu_ram_pagesize(rb);
    uint64_t page_count = length / page_size;
    size_t host_page_size = qemu_real_host_page_size();
    size_t vec_stride = page_size / host_page_size;
    g_autofree unsigned char *vec = NULL;
    uint64_t i;

    /*
     * In userfaultfd mode, faulted_size is synchronized with donatable_mutex
     * rather than atomics, so eph_mem_account_discard() can't safely update it.
     * Fail so the caller leaves the memory mapped.
     */
    if (backend->use_userfaultfd) {
        return -ENOTSUP;
    }

    if (page_count == 0) {
        *present = 0;
        return 0;
    }

    vec = g_malloc(page_count * vec_stride);
    if (mincore(ramblock_ptr(rb, offset), page_count * page_size, vec)) {
        return -errno;
    }

    /* Every base page of a huge page has the same value, so check the first */
    for (i = 0; i < page_count; i++) {
        if (vec[i * vec_stride] & 1) {
            count++;
        }
    }

    *present = count * page_size;
    return 0;
}

/*
 * amt bytes have been unmapped from the backend, so remove it from the
 * accounting of faulted in memory
 */
void eph_mem_account_discard(HostMemoryBackend *backend, uint64_t amt)
{
    uint64_t old_faulted_size;
    uint64_t new_faulted_size;
    uint64_t cmpxchg_ret;
    uint64_t donated_size;
    uint64_t old_used;
    uint64_t old_chunks;
    uint64_t new_chunks;
    uint64_t new_used;
    bool any_revoked;

    do {
        old_faulted_size = qatomic_read(backend->faulted_size);
        new_faulted_size = old_faulted_size - MIN(amt, old_faulted_size);
        cmpxchg_ret = qatomic_cmpxchg(backend->faulted_size, old_faulted_size,
                                      new_faulted_size);
    } while (cmpxchg_ret != old_faulted_size);

    if (amt > old_faulted_size) {
        warn_report_once("%s: discarded %" PRIu64 " bytes, but only %" PRIu64
                         " bytes were accounted as faulted in",
                         backend->canonical_path, amt, old_faulted_size);
    }

    /*
     * It's OK not to take the lock here. If we erroneously tell the
     * orchestrator that memory is available when it's not, the orchestrator's
     * request will just be rejected later.
     */
    donated_size = qatomic_read(backend->donated_size);
    old_used = donated_size + old_faulted_size;
    if (old_used <= backend->size) {
        old_chunks = (backend->size - old_used) / EPH_MEM_DONATION_GRANULARITY;
    } else {
        old_chunks = 0;
    }
    new_used = donated_size + new_faulted_size;
    if (new_used <= backend->size) {
        new_chunks = (backend->size - new_used) / EPH_MEM_DONATION_GRANULARITY;
    } else {
        new_chunks = 0;
    }

    /*
     * If this makes a new chunk of ephemeral memory available for donation,
     * we should let the orchestrator know.
     */
    any_revoked = qatomic_read(backend->revoked_size) != 0;
    if (new_chunks > old_chunks && new_chunks > 1 && !any_revoked) {
        qapi_event_send_eph_mem_available(backend->canonical_path);
    }

    event_notifier_set(&backend->donatable_return_notifier);
}

HostMemoryBackend *eph_mem_backend_from_ram_block(RAMBlock *rb)
{
    Object *owner = memory_region_owner(rb->mr);
    HostMemoryBackend *backend = NULL;

    backend = (HostMemoryBackend *)object_dynamic_cast(owner,
        TYPE_MEMORY_BACKEND);
    if (!backend || !backend->donatable || !eph_mem_is_initialized(backend)) {
        return NULL;
    }

    return backend;
}

static int eph_mem_add_donatable_size(Object *obj, void *opaque)
{
    uint64_t *total = opaque;
    HostMemoryBackend *backend;

    backend = (HostMemoryBackend *)object_dynamic_cast(obj,
        TYPE_MEMORY_BACKEND);
    if (backend && backend->donatable &&
        host_memory_backend_is_mapped(backend)) {
        *total += backend->size;
    }

    return 0;
}

/*
 * Return the total size of donatable memory that is in use by the VM.
 * Donatable memory is managed by eph-mem rather than by ballooning, so balloon
 * devices exclude it from the VM's memory size when interpreting targets.
 * This assumes that donatable backends are only used by base RAM or pc-dimms.
 */
uint64_t eph_mem_get_donatable_size(void)
{
    uint64_t total = 0;

    object_child_foreach_recursive(object_get_objects_root(),
                                   eph_mem_add_donatable_size, &total);
    return total;
}

static HostMemoryBackend *eph_mem_backend_from_path(const char *path,
    Error **errp)
{
    Object *obj;
    HostMemoryBackend *backend;
    bool ambiguous = false;

    obj = object_resolve_path_type(path, TYPE_MEMORY_BACKEND, &ambiguous);
    if (ambiguous) {
        error_setg(errp, "Object '%s' is ambiguous", path);
        return NULL;
    }
    if (!obj) {
        error_setg(errp, "Object '%s' not found or is not a memory backend",
                   path);
        return NULL;
    }
    backend = MEMORY_BACKEND(obj);

    if (!backend->donatable) {
        error_setg(errp, "Memory backend '%s' at %s is not donatable",
                   object_get_typename(OBJECT(backend)), path);
        return NULL;
    }
    if (!eph_mem_is_initialized(backend)) {
        error_setg(errp, "Memory backend '%s' at %s is not initialized for "
                   "ephemeral memory",
                   object_get_typename(OBJECT(backend)), path);
        return NULL;
    }

    return backend;
}

static void eph_mem_revoke_memory_bh(void *opaque)
{
    EphMemBHRevokeData *data = opaque;

    eph_mem_revoke_memory(data->backend_path, data->size);
    g_free(data->backend_path);
    g_free(data);
}

/* Called with backend->donatable_mutex held */
static bool eph_mem_handler_live(HostMemoryBackend *backend, Error **errp)
{
    if (backend->donatable_thread_exit) {
        error_setg(errp, "Memory backend '%s' at %s is being torn down",
                   object_get_typename(OBJECT(backend)),
                   backend->canonical_path);
        return false;
    }

    return true;
}

/* Callers must hold backend->donatable_mutex */
static uint64_t eph_mem_get_used_size(HostMemoryBackend *backend)
{
    return qatomic_read(backend->donated_size)
        + qatomic_read(backend->faulted_size);
}

/*
 * Mirror admit_fault_cas_loop() in bpf_fault.bpf.c: a fault is admitted only
 * if donated + faulted + one page (+ a per-vCPU buffer when memory has been
 * donated) fits in the backend. Callers must hold backend->donatable_mutex.
 */
static uint64_t eph_mem_bpf_required_size(HostMemoryBackend *backend)
{
    EBPFFaultContext *ctx = &backend->bpf_fault_ctx;
    uint64_t required = eph_mem_get_used_size(backend) + ctx->page_size;

    if (qatomic_read(backend->donated_size) > 0) {
        required += ctx->num_vcpus * ctx->page_size;
    }
    return required;
}

static int eph_mem_wait_for_return(HostMemoryBackend *backend)
{
    struct pollfd pollfds[2];
    int64_t start_time;
    int64_t end_time;
    int ret;

    start_time = qemu_clock_get_us(QEMU_CLOCK_REALTIME);

    pollfds[0].fd = event_notifier_get_fd(&backend->donatable_return_notifier);
    pollfds[0].events = POLLIN;
    pollfds[1].fd = event_notifier_get_fd(&backend->donatable_exit_notifier);
    pollfds[1].events = POLLIN;

    ret = poll(pollfds, 2, -1);
    if (ret < 0) {
        if (errno == EINTR) {
            return 0;
        }
        error_report("poll failed: %s", strerror(errno));
        return -1;
    }

    /*
     * These are unlikely to occur. Just do a cursory check.
     */
    if ((pollfds[0].revents | pollfds[1].revents) &
        (POLLERR | POLLHUP | POLLNVAL)) {
        error_report("Unexpected poll revents: %d %d",
                     pollfds[0].revents, pollfds[1].revents);
        return -1;
    }

    /*
     * We don't have to do anything but consume the events here. The caller
     * will check the state on return and take appropriate action.
     */
    if (pollfds[0].revents & POLLIN) {
        event_notifier_test_and_clear(&backend->donatable_return_notifier);
    }
    if (pollfds[1].revents & POLLIN) {
        event_notifier_test_and_clear(&backend->donatable_exit_notifier);
    }

    end_time = qemu_clock_get_us(QEMU_CLOCK_REALTIME);
    trace_eph_mem_wait_for_return(end_time - start_time);
    return 0;
}

static void eph_mem_thread_cleanup(HostMemoryBackend *backend)
{
    uint64_t donated_size;
    qemu_mutex_lock(&backend->donatable_mutex);
    backend->donatable_thread_exit = true;
    donated_size = qatomic_read(backend->donated_size)
        - qatomic_read(backend->revoked_size);
    qatomic_add(backend->revoked_size, donated_size);
    qemu_mutex_unlock(&backend->donatable_mutex);

    /*
     * Since we can no longer process userfaults, revoke the memory.
     * We can directly call eph_mem_revoke_memory() here instead of using
     * aio_bh_schedule_oneshot() since we are no longer processing userfault
     * events, so there's no blocking concern.
     * TODO: Might want to separate out error case where the donor VM still
     * might need the memory vs. the shutdown case where the donor VM no longer
     * needs the memory.
     */
    eph_mem_revoke_memory(backend->canonical_path, donated_size);
}

/* Inspired by postcopy_ram_fault_thread */
static void *eph_mem_userfault_thread(void *opaque)
{
    const int EPH_MEM_COPY_MAX_RETRIES = 3;
    HostMemoryBackend *backend = opaque;
    struct pollfd pollfds[2];
    size_t pagesize;
    void *ptr;
    uint64_t sz;
    int ret;
    int retries;

    rcu_register_thread();

    pagesize = host_memory_backend_pagesize(backend);
    ptr = memory_region_get_ram_ptr(&backend->mr);
    sz = memory_region_size(&backend->mr);

    pollfds[0].fd = backend->userfault_fd;
    pollfds[0].events = POLLIN;
    pollfds[1].fd = event_notifier_get_fd(&backend->donatable_exit_notifier);
    pollfds[1].events = POLLIN;

    while (true) {
        ret = poll(pollfds, 2, -1);
        if (ret < 0) {
            if (errno == EINTR) {
                continue;
            }
            error_report("poll failed: %s", strerror(errno));
            goto unregister;
        }

        if (pollfds[1].revents & POLLIN) {
            event_notifier_test_and_clear(&backend->donatable_exit_notifier);
            /* Eventfd was signaled, time to exit */
            break;
        }

        /*
         * These are unlikely to occur. Just do a cursory check.
         */
        if ((pollfds[0].revents | pollfds[1].revents) &
            (POLLERR | POLLHUP | POLLNVAL)) {
            error_report("Unexpected poll revents: %d %d",
                         pollfds[0].revents, pollfds[1].revents);
            goto unregister;
        }

        if (pollfds[0].revents & POLLIN) {
            EphMemBHRevokeData *revoke_data;
            struct uffd_msg msg;
            uintptr_t aligned_addr;
            uint64_t used_size;
            int64_t headroom;
            uint64_t size_to_revoke;
            ssize_t nread;
            bool warned = false;

            /* TODO: Batch read fault messages */
            nread = read(backend->userfault_fd, &msg, sizeof(msg));
            if (nread != sizeof(msg)) {
                if (nread < 0 && errno == EAGAIN) {
                    /* No data to read, continue polling */
                    continue;
                } else if (nread < 0) {
                    error_report("Failed to read from userfaultfd: %s",
                                 strerror(errno));
                } else {
                    error_report("Read %zd bytes from userfaultfd, expected "
                                 "%zu", nread, sizeof(msg));
                }
                goto unregister;
            }

            if (msg.event != UFFD_EVENT_PAGEFAULT) {
                error_report("Unexpected event on userfaultfd: %u",
                             msg.event);
                continue;
            }

            /* Handle the page fault */
            aligned_addr = ROUND_DOWN(msg.arg.pagefault.address, pagesize);

            qemu_mutex_lock(&backend->donatable_mutex);
            /* Do we have enough memory to satisfy the request? */
            used_size = eph_mem_get_used_size(backend) + pagesize;
            /*
             * Try to always have at least EPH_MEM_DONATION_GRANULARITY of
             * headroom, including the revocation requests in flight.
             */
            headroom = backend->size + *backend->revoked_size - used_size;
            size_to_revoke = MIN(EPH_MEM_DONATION_GRANULARITY,
                *backend->donated_size - *backend->revoked_size);
            if (headroom <= EPH_MEM_DONATION_GRANULARITY
                && size_to_revoke > 0) {
                *backend->revoked_size += size_to_revoke;

                /*
                 * Defer sending to another thread so we don't block the
                 * userfault handler
                 */
                revoke_data = g_new(EphMemBHRevokeData, 1);
                revoke_data->backend_path = g_strdup(backend->canonical_path);
                revoke_data->size = size_to_revoke;
                aio_bh_schedule_oneshot(qemu_get_aio_context(),
                    eph_mem_revoke_memory_bh, revoke_data);
            }

            while (used_size > backend->size) {
                if (!warned) {
                    warn_report("%s: waiting for memory to be returned",
                                backend->canonical_path);
                    warned = true;
                }

                qemu_mutex_unlock(&backend->donatable_mutex);
                /*
                 * Must drop the lock here since qmp_eph_mem_return_capacity
                 * takes it
                 */
                if (eph_mem_wait_for_return(backend)) {
                    goto unregister;
                }
                qemu_mutex_lock(&backend->donatable_mutex);

                if (backend->donatable_thread_exit) {
                    qemu_mutex_unlock(&backend->donatable_mutex);
                    goto unregister;
                }

                used_size = eph_mem_get_used_size(backend) + pagesize;
            }
            *backend->faulted_size += pagesize;
            qemu_mutex_unlock(&backend->donatable_mutex);

            retries = 0;
retry:
            ret = eph_mem_uffd_copy(backend->userfault_fd,
                                 (void *)aligned_addr, eph_mem_zero_page,
                                 pagesize, NULL);
            if (ret < 0) {
                if (ret == -EAGAIN && retries < EPH_MEM_COPY_MAX_RETRIES) {
                    /* Try again */
                    retries++;
                    g_usleep(100);
                    goto retry;
                } else if (ret != -EEXIST) {
                    error_report("Failed to copy zero page to faulting address "
                                 "%p: %s",
                                 (void *)aligned_addr, strerror(-ret));
                    goto unregister;
                }
                qemu_mutex_lock(&backend->donatable_mutex);
                *backend->faulted_size -= pagesize;
                qemu_mutex_unlock(&backend->donatable_mutex);
            }
        }
    }

unregister:
    eph_mem_thread_cleanup(backend);
    uffd_unregister_memory(backend->userfault_fd, ptr, sz);
    rcu_unregister_thread();
    return NULL;
}

static void *eph_mem_bpf_fault_thread(void *opaque)
{
    HostMemoryBackend *backend = opaque;
    EBPFFaultContext *ctx = &backend->bpf_fault_ctx;
    uint64_t backend_size = backend->size;
    uint64_t used_size;
    struct pollfd pollfds[3];

    /* Notifier to revoke memory */
    pollfds[0].fd = backend->bpf_fault_ctx.epoll_fd;
    pollfds[0].events = POLLIN;
    /* Notifier that a thread is waiting on bpf-fault */
    pollfds[1].fd = backend->bpf_fault_ctx.link_fd;
    pollfds[1].events = POLLIN;
    /* Notifier for signalling exit */
    pollfds[2].fd = event_notifier_get_fd(&backend->donatable_exit_notifier);
    pollfds[2].events = POLLIN;

    while (true) {
        int ret = poll(pollfds, 3, -1);
        if (ret < 0) {
            if (errno == EINTR) {
                continue;
            }
            error_report("poll failed: %s", strerror(errno));
            break;
        }

        if (pollfds[2].revents & POLLIN) {
            event_notifier_test_and_clear(&backend->donatable_exit_notifier);
            /* Eventfd was signaled, time to exit */
            break;
        }

        /*
         * These are unlikely to occur. Just do a cursory check.
         */
        if ((pollfds[0].revents | pollfds[1].revents | pollfds[2].revents) &
            (POLLERR | POLLHUP | POLLNVAL)) {
            error_report("Unexpected poll revents: %d %d %d",
                         pollfds[0].revents, pollfds[1].revents,
                         pollfds[2].revents);
            break;
        }

        if (pollfds[0].revents & POLLIN) {
            if (ebpf_fault_consume_revoke(&backend->bpf_fault_ctx) < 0) {
                error_report("Failed to consume revoke event");
                break;
            }
        }

        if (pollfds[1].revents & POLLIN) {
            bool warned = false;

            ret = ebpf_fault_consume_wait(&backend->bpf_fault_ctx, NULL);
            if (ret < 0 && ret != -EAGAIN) {
                error_report("Failed to consume wait event: %s",
                             strerror(-ret));
                break;
            }
            /* It's harmless to recheck the condition on -EAGAIN */

            qemu_mutex_lock(&backend->donatable_mutex);
            used_size = eph_mem_bpf_required_size(backend);
            qemu_mutex_unlock(&backend->donatable_mutex);

            while (used_size > backend_size) {
                if (!warned) {
                    warned = true;
                    warn_report("%s: waiting for memory to be returned",
                                backend->canonical_path);
                }

                if (eph_mem_wait_for_return(backend)) {
                    goto unregister;
                }

                WITH_QEMU_LOCK_GUARD(&backend->donatable_mutex) {
                    if (backend->donatable_thread_exit) {
                        goto unregister;
                    }
                    used_size = eph_mem_bpf_required_size(backend);
                }
            }

            /*
             * We should have enough memory now. Wake up the threads to try the
             * page fault again. We can safely wake up all waiting threads since
             * they are all waiting on the same condition.
             */
            if (ebpf_fault_wake_all(ctx)) {
                error_report("Failed to wake all waiting threads");
                goto unregister;
            }
        }
    }

unregister:
    ebpf_fault_detach(&backend->bpf_fault_ctx);
    eph_mem_thread_cleanup(backend);
    return NULL;
}

static int eph_mem_userfaultfd_init(HostMemoryBackend *backend, Error **errp)
{
    struct uffdio_api api_struct = {0};
    struct uffdio_register reg_struct;
    uint64_t ioctl_mask;
    void *ptr;
    uint64_t sz;

    if (!eph_mem_zero_page) {
        eph_mem_zero_page = qemu_ram_mmap(-1, MAX_PAGESIZE, MAX_PAGESIZE,
                                          QEMU_MAP_READONLY, 0);
        if (eph_mem_zero_page == MAP_FAILED) {
            error_setg(errp, "Failed to allocate zero page");
            eph_mem_zero_page = NULL;
            return -1;
        }
    }

    backend->userfault_fd = uffd_open(O_CLOEXEC | O_NONBLOCK);
    if (backend->userfault_fd < 0) {
        backend->userfault_fd = -1;
        error_setg_errno(errp, errno, "Userfaultfd not available");
        return -1;
    }

    api_struct.api = UFFD_API;
    api_struct.features = 0;
    if (ioctl(backend->userfault_fd, UFFDIO_API, &api_struct)) {
        error_setg_errno(errp, errno, "UFFDIO_API failed");
        goto cleanup_uffd;
    }
    ioctl_mask = 1ULL << _UFFDIO_REGISTER | 1ULL << _UFFDIO_UNREGISTER;
    if ((api_struct.ioctls & ioctl_mask) != ioctl_mask) {
        error_setg(errp, "Missing userfault features: %" PRIx64,
                   (uint64_t)(~api_struct.ioctls & ioctl_mask));
        goto cleanup_uffd;
    }

    ptr = memory_region_get_ram_ptr(&backend->mr);
    sz = memory_region_size(&backend->mr);
    reg_struct.range.start = (uintptr_t)ptr;
    reg_struct.range.len = sz;
    reg_struct.mode = UFFDIO_REGISTER_MODE_MISSING;
    if (ioctl(backend->userfault_fd, UFFDIO_REGISTER, &reg_struct)) {
        error_setg_errno(errp, errno, "UFFDIO_REGISTER failed");
        goto cleanup_uffd;
    }
    if (!(reg_struct.ioctls & (1ULL << _UFFDIO_COPY))) {
        error_setg(errp, "Region doesn't support COPY");
        goto cleanup_uffd;
    }

    backend->revoked_size = g_new0(uint64_t, 1);
    backend->donated_size = g_new0(uint64_t, 1);
    backend->faulted_size = g_new0(uint64_t, 1);

    qemu_thread_create(&backend->donatable_thread, "eph-mem-fault",
                       eph_mem_userfault_thread, backend, QEMU_THREAD_JOINABLE);

    return 0;

cleanup_uffd:
    close(backend->userfault_fd);
    backend->userfault_fd = -1;
    return -1;
}

static int eph_mem_bpf_fault_init(HostMemoryBackend *backend, Error **errp)
{
    if (!ebpf_fault_load(&backend->bpf_fault_ctx, backend, errp)) {
        return -1;
    }

    qemu_thread_create(&backend->donatable_thread, "eph-mem-fault",
                       eph_mem_bpf_fault_thread, backend, QEMU_THREAD_JOINABLE);

    return 0;
}

int eph_mem_backend_init(HostMemoryBackend *backend, Error **errp)
{
    size_t pagesize = host_memory_backend_pagesize(backend);

    /*
     * Doesn't actually set up eBPF, but sets the initial state which is needed
     * to singal that eBPF is not set up.
     */
    ebpf_fault_init(&backend->bpf_fault_ctx);

    if (pagesize > MAX_PAGESIZE) {
        error_setg(errp, "Page size %zu is larger than the maximum supported "
                   "page size %zu", pagesize, MAX_PAGESIZE);
        return -1;
    }

    if (!QEMU_IS_ALIGNED(backend->size, pagesize)) {
        error_setg(errp, "'donatable=on' requires size to be multiple of the "
                   "page size %zx", pagesize);
        return -1;
    }

    backend->canonical_path = object_get_canonical_path(OBJECT(backend));
    if (!backend->canonical_path) {
        error_setg(errp, "Failed to get canonical path for memory backend");
        return -1;
    }

    if (event_notifier_init(&backend->donatable_exit_notifier, 0)) {
        error_setg(errp, "Failed to initialize donatable exit event notifier");
        goto cleanup_path;
    }

    if (event_notifier_init(&backend->donatable_return_notifier, 0)) {
        error_setg(errp,
            "Failed to initialize donatable return event notifier");
        goto cleanup_exit_notifier;
    }

    qemu_mutex_init(&backend->donatable_mutex);

    if (backend->use_userfaultfd) {
        if (eph_mem_userfaultfd_init(backend, errp)) {
            goto cleanup_mutex;
        }
    } else {
        if (eph_mem_bpf_fault_init(backend, errp)) {
            goto cleanup_mutex;
        }
    }

    return 0;
cleanup_mutex:
    qemu_mutex_destroy(&backend->donatable_mutex);
    event_notifier_cleanup(&backend->donatable_return_notifier);
cleanup_exit_notifier:
    event_notifier_cleanup(&backend->donatable_exit_notifier);
cleanup_path:
    g_free(backend->canonical_path);
    backend->canonical_path = NULL;
    return -1;
}

void eph_mem_backend_finalize(HostMemoryBackend *backend)
{
    /* Check if ephemeral memory stuff has been initialized */
    if (!eph_mem_is_initialized(backend)) {
        return;
    }

    /* First, end the fault thread to make sure it's done working */
    qemu_mutex_lock(&backend->donatable_mutex);
    backend->donatable_thread_exit = true;
    qemu_mutex_unlock(&backend->donatable_mutex);
    event_notifier_set(&backend->donatable_exit_notifier);
    qemu_thread_join(&backend->donatable_thread);

    if (backend->use_userfaultfd) {
        g_free(backend->revoked_size);
        g_free(backend->donated_size);
        g_free(backend->faulted_size);
        backend->revoked_size = NULL;
        backend->donated_size = NULL;
        backend->faulted_size = NULL;

        close(backend->userfault_fd);
        backend->userfault_fd = -1;
    } else {
        /*
         * Take the lock here because ebpf_fault_destroy sets the revoked,
         * faulted, and donated pointers to NULL.
         */
        qemu_mutex_lock(&backend->donatable_mutex);
        ebpf_fault_destroy(&backend->bpf_fault_ctx, backend);
        qemu_mutex_unlock(&backend->donatable_mutex);
    }
    g_free(backend->canonical_path);
    backend->canonical_path = NULL;

    qemu_mutex_destroy(&backend->donatable_mutex);

    event_notifier_cleanup(&backend->donatable_exit_notifier);
    event_notifier_cleanup(&backend->donatable_return_notifier);
}

EphMemDonateResult *qmp_eph_mem_donate_capacity(const char *path, uint64_t size,
    Error **errp)
{
    HostMemoryBackend *backend;
    EphMemDonateResult *result;
    uint64_t donated_size = 0;
    uint64_t remaining_size;
    uint64_t used_size;

    if (size == 0) {
        error_setg(errp, "Cannot donate zero bytes");
        return NULL;
    }

    if (!QEMU_IS_ALIGNED(size, EPH_MEM_DONATION_GRANULARITY)) {
        error_setg(errp, "Donation size %" PRIu64 " is not a multiple of the "
                   "donation granularity %" PRIi64,
                   size, EPH_MEM_DONATION_GRANULARITY);
        return NULL;
    }

    backend = eph_mem_backend_from_path(path, errp);
    if (!backend) {
        return NULL;
    }

    WITH_QEMU_LOCK_GUARD(&backend->donatable_mutex) {
        if (!eph_mem_handler_live(backend, errp)) {
            return NULL;
        }
        /* If a revocation request is in flight, don't allow new donations */
        if (qatomic_read(backend->revoked_size) > 0) {
            donated_size = 0;
            break;
        }
        /*
         * Only whole blocks can be granted, so a backend whose size is not a
         * multiple of the granularity keeps a permanently undonatable tail.
         * Also, make sure we have at least EPH_MEM_DONATION_GRANULARITY of
         * headroom.
         */
        used_size = eph_mem_get_used_size(backend);
        remaining_size = backend->size >= used_size ?
            backend->size - used_size : 0;
        remaining_size = QEMU_ALIGN_DOWN(remaining_size,
            EPH_MEM_DONATION_GRANULARITY);

        if (remaining_size >= EPH_MEM_DONATION_GRANULARITY) {
            remaining_size -= EPH_MEM_DONATION_GRANULARITY;
        }

        donated_size = MIN(size, remaining_size);

        qatomic_add(backend->donated_size, donated_size);
    }
    result = g_malloc0(sizeof(*result));
    result->granted = donated_size;
    return result;
}

void qmp_eph_mem_return_capacity(const char *path, uint64_t size, bool has_id,
    int64_t id, Error **errp)
{
    HostMemoryBackend *backend;
    uint64_t old_revoked_size;
    uint64_t new_revoked_size;
    uint64_t cmpxchg_ret;
    int64_t return_time_us;
    int64_t sent_time_us;

    /*
     * TODO: If id exists, check that it matches an in flight revocation
     * request.
     */

    if (size == 0) {
        error_setg(errp, "Cannot return zero bytes");
        return;
    }

    if (!QEMU_IS_ALIGNED(size, EPH_MEM_DONATION_GRANULARITY)) {
        error_setg(errp, "Returned size %" PRIu64 " is not a multiple of the "
                   "donation granularity %" PRIi64,
                   size, EPH_MEM_DONATION_GRANULARITY);
        return;
    }

    backend = eph_mem_backend_from_path(path, errp);
    if (!backend) {
        return;
    }

    WITH_QEMU_LOCK_GUARD(&backend->donatable_mutex) {
        /*
         * We don't check eph_mem_handler_live() here because when the fault
         * thread exits on error, it revokes all the remaining donated memory.
         * We still want to account for the orchestrator's reply here.
         * Backends torn down via finalize are freed first, so responses from
         * those revocation requests will never reach here.
         */

        if (size > qatomic_read(backend->donated_size)) {
            error_setg(errp, "Cannot return %" PRIu64 " bytes from memory "
                       "backend '%s' at %s. Has donated %" PRIu64 " bytes",
                       size, object_get_typename(OBJECT(backend)), path,
                       qatomic_read(backend->donated_size));
            return;
        }

        qatomic_sub(backend->donated_size, size);
        /*
         * We could get returned capacity not related to revocation requests,
         * so make sure we don't underflow backend->revoked_size.
         * Do compare-and-swap loop even under lock since the eBPF program
         * doesn't abide by the lock.
         */
        do {
            old_revoked_size = qatomic_read(backend->revoked_size);
            new_revoked_size = old_revoked_size - MIN(size, old_revoked_size);
            cmpxchg_ret = qatomic_cmpxchg(backend->revoked_size, old_revoked_size,
                new_revoked_size);
        } while (cmpxchg_ret != old_revoked_size);

        /*
         * eph_mem_account_discard() does not notify the orchestrator that
         * memory is available if there is an outstanding revoke. Therefore,
         * if we have at least 2 available chunks to donate after the revoke,
         * we should let the orchestrator know now.
         */
        if (new_revoked_size == 0) {
            uint64_t used_size = eph_mem_get_used_size(backend);
            uint64_t available_chunks = backend->size >= used_size ?
                (backend->size - used_size) / EPH_MEM_DONATION_GRANULARITY : 0;
            if (available_chunks > 1) {
                qapi_event_send_eph_mem_available(backend->canonical_path);
            }
        }
        event_notifier_set(&backend->donatable_return_notifier);
    }
    return_time_us = qemu_clock_get_us(QEMU_CLOCK_REALTIME);
    sent_time_us = qatomic_read(&eph_mem_revoke_sent_time_us);
    trace_eph_mem_return_capacity(path, size, has_id ? id : 0,
                                  return_time_us - sent_time_us);
}
