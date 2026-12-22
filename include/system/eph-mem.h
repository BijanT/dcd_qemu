#ifndef SYSTEM_EPH_MEM_H
#define SYSTEM_EPH_MEM_H

#include "system/hostmem.h"
#include "qapi/error.h"
#include "qemu/units.h"

#define EPH_MEM_DONATION_GRANULARITY ((int64_t)256 * MiB)

#ifdef CONFIG_LINUX

int eph_mem_backend_init(HostMemoryBackend *backend, Error **errp);
void eph_mem_backend_finalize(HostMemoryBackend *backend);
void eph_mem_revoke_memory(const char *backend_path, uint64_t size);
HostMemoryBackend *eph_mem_backend_from_ram_block(RAMBlock *rb);
int eph_mem_count_present(HostMemoryBackend *backend, uint64_t offset,
    uint64_t length, uint64_t *present);
void eph_mem_account_discard(HostMemoryBackend *backend, uint64_t amt);
uint64_t eph_mem_get_donatable_size(void);

#else

static inline int eph_mem_backend_init(HostMemoryBackend *backend, Error **errp)
{
    return 0;
}

static inline void eph_mem_backend_finalize(HostMemoryBackend *backend)
{
}

static inline void eph_mem_revoke_memory(const char *backend_path, uint64_t size)
{
}

static inline HostMemoryBackend *eph_mem_backend_from_ram_block(RAMBlock *rb)
{
    return NULL;
}

static inline int eph_mem_count_present(HostMemoryBackend *backend,
    uint64_t offset, uint64_t length, uint64_t *present)
{
    return -ENOSYS;
}

static inline void eph_mem_account_discard(HostMemoryBackend *backend,
    uint64_t amt)
{
}

static inline uint64_t eph_mem_get_donatable_size(void)
{
    return 0;
}

#endif /* CONFIG_LINUX */

#endif /* SYSTEM_EPH_MEM_H */
