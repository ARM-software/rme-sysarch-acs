/** @file
 * Copyright (c) 2022-2023, 2025-2026, Arm Limited or its affiliates. All rights reserved.
 * SPDX-License-Identifier : Apache-2.0

 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 **/
#include "val_smmu_v3.h"
#include "include/val_smmu.h"

#define MAX_LOG2_CMD_QUEUE_SIZE 8U

smmu_dev_t *g_smmu;
extern uint32_t g_num_smmus;

struct smmu_master_node {
    smmu_master_t *master;
    struct smmu_master_node *next;
};

struct smmu_master_node *g_smmu_master_list_head = NULL;

uint64_t align_to_size(uint64_t addr,  uint64_t size)
{
    return ((size - (addr & (size-1)) + addr) & ~(size-1));
}

#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
static void *smmu_sim_alloc_aligned_zeroed(uint32_t size)
{
    void *ptr = val_aligned_alloc(size, size);

    if (ptr != NULL)
        val_memory_set(ptr, size, 0);

    return ptr;
}
#endif

static uint32_t smmu_trace_index(smmu_dev_t *smmu)
{
    if ((g_smmu == NULL) || (smmu == NULL))
        return 0;

    return (uint32_t)(smmu - g_smmu);
}

static void smmu_trace_step(smmu_dev_t *smmu, const char *step)
{
    val_print(ACS_PRINT_INFO, " ACS SMMU[%d]: ", smmu_trace_index(smmu));
    val_print(ACS_PRINT_INFO, (char8_t *)step, 0);
}

static uint32_t smmu_cmdq_inc_prod(smmu_queue_t *q)
{
    return (q->prod + 1) & ((0x1ul << (q->log2nent + 1)) - 1);
}

static uint32_t smmu_queue_full(smmu_queue_t *q)
{
    uint32_t index_mask = ((0x1ul << q->log2nent) - 1);
    uint32_t wrap_mask = (0x1ul << q->log2nent);

    return ((q->prod & index_mask) == (q->cons & index_mask)) &&
           ((q->prod & wrap_mask) != (q->cons & wrap_mask));
}

static uint32_t smmu_queue_empty(smmu_queue_t *q)
{
    uint32_t index_mask = ((0x1ul << q->log2nent) - 1);
    uint32_t wrap_mask = (0x1ul << q->log2nent);

    return ((q->prod & index_mask) == (q->cons & index_mask)) &&
           ((q->prod & wrap_mask) == (q->cons & wrap_mask));
}

static int smmu_cmdq_build_cmd(uint64_t *cmd, uint8_t opcode)
{
    val_memory_set(cmd, CMDQ_DWORDS_PER_ENT << 3, 0);
    cmd[0] |= BITFIELD_SET(CMDQ_0_OP, opcode);

    switch (opcode) {
    case CMDQ_OP_TLBI_EL2_ALL:
    case CMDQ_OP_TLBI_NSNH_ALL:
    case CMDQ_OP_CMD_SYNC:
        break;
    case CMDQ_OP_CFGI_ALL:
        cmd[1] |= BITFIELD_SET(CMDQ_CFGI_1_RANGE, CMDQ_CFGI_1_ALL_STES);
        break;
    default:
        val_print(ACS_PRINT_ERR, " Unsupported SMMU command 0x%x    ", opcode);
        return -1;
    }

    return 0;
}

static int smmu_cmdq_write_cmd(smmu_dev_t *smmu, uint64_t *cmd)
{
    uint32_t timeout = SMMU_CMDQ_POLL_TIMEOUT;
    int ret = 0, i;
    uint64_t *cmd_dst;
    smmu_cmd_queue_t *cmdq = &smmu->cmdq;

    smmu_queue_t queue = {
                .log2nent = cmdq->queue.log2nent,
            };

    while (smmu_queue_full(&cmdq->queue) && timeout)
        timeout--;

    if (!timeout) {
        val_print(ACS_PRINT_ERR, " SMMU CMD queue is full     ", 0);
        return -1;
    }

    queue.prod = val_mmio_read((uint64_t)cmdq->prod_reg);
    cmd_dst = (uint64_t *)(cmdq->base + ((queue.prod & ((0x1ull << queue.log2nent) - 1)) * (cmdq->entry_size)));
    for (i = 0; i < CMDQ_DWORDS_PER_ENT; ++i)
        cmd_dst[i] = cmd[i];
    queue.prod = smmu_cmdq_inc_prod(&queue);

    ArmExecuteMemoryBarrier();
    val_mmio_write((uint64_t)cmdq->prod_reg, queue.prod);

    return ret;
}

static int smmu_cmdq_issue_cmd(smmu_dev_t *smmu,
                   uint8_t opcode)
{
    uint64_t cmd[CMDQ_DWORDS_PER_ENT];

    if (smmu_cmdq_build_cmd(cmd, opcode))
        return -1;

    return smmu_cmdq_write_cmd(smmu, cmd);
}

static int smmu_cmdq_poll_until_consumed(smmu_dev_t *smmu)
{
    uint32_t timeout = SMMU_CMDQ_POLL_TIMEOUT;
    smmu_cmd_queue_t *cmdq = &smmu->cmdq;
    smmu_queue_t queue = {
                .log2nent = smmu->cmdq.queue.log2nent,
                .prod = val_mmio_read((uint64_t)smmu->cmdq.prod_reg),
                .cons = val_mmio_read((uint64_t)smmu->cmdq.cons_reg)
            };

    while (timeout > 0) {
        if (smmu_queue_empty(&queue))
            break;
        queue.cons = val_mmio_read((uint64_t)cmdq->cons_reg);
        timeout--;
    }

    if (!timeout) {
        smmu_trace_step(smmu, "CMDQ poll timeout\n");
        val_print(ACS_PRINT_ERR,
            " CMDQ poll timeout at 0x%08x", queue.prod);
        val_print(ACS_PRINT_ERR,
            " prod_reg = 0x%08x", val_mmio_read((uint64_t)smmu->cmdq.prod_reg));
        val_print(ACS_PRINT_ERR,
            " cons_reg = 0x%08x", val_mmio_read((uint64_t)smmu->cmdq.cons_reg));
        val_print(ACS_PRINT_ERR,
            " gerror   = 0x%08x", val_mmio_read(smmu->base + SMMU_GERROR_OFFSET));
        val_print(ACS_PRINT_ERR,
            " gerrorn  = 0x%08x", val_mmio_read(smmu->base + SMMU_GERRORN_OFFSET));
        return -1;
    }
    return 0;
}

static void smmu_strtab_write_ste(smmu_master_t *master, uint64_t *ste)
{
    uint64_t val = STRTAB_STE_0_V;
    smmu_stage2_config_t *stage2_cfg = NULL;
    smmu_stage1_config_t *stage1_cfg = NULL;

    if (master) {
        switch (master->stage) {
        case SMMU_STAGE_S1:
            stage1_cfg = &master->stage1_config;
            break;
        case SMMU_STAGE_S2:
            stage2_cfg = &master->stage2_config;
            break;
        default:
            return;
        }
    }
    else
    {
        val |= BITFIELD_SET(STRTAB_STE_0_CONFIG,
                    STRTAB_STE_0_CONFIG_ABORT);

        ste[0] = val;
        ste[1] = BITFIELD_SET(STRTAB_STE_1_SHCFG,
                 STRTAB_STE_1_SHCFG_INCOMING);
        ste[2] = 0;
        return;
    }

    if (stage2_cfg) {
        ste[1] |= BITFIELD_SET(STRTAB_STE_1_STRW, 0x2) |
                  BITFIELD_SET(STRTAB_STE_1_EATS, 0x1);
        ste[2] = (BITFIELD_SET(STRTAB_STE_2_S2VMID, stage2_cfg->vmid) |
              BITFIELD_SET(STRTAB_STE_2_VTCR, stage2_cfg->vtcr) |
              STRTAB_STE_2_S2PTW | STRTAB_STE_2_S2AA64 |
              STRTAB_STE_2_S2R);

        ste[3] = (stage2_cfg->vttbr & STRTAB_STE_3_S2TTB_MASK);

        val |= BITFIELD_SET(STRTAB_STE_0_CONFIG, STRTAB_STE_0_CONFIG_S2_TRANS);
    }

    if (stage1_cfg) {
        ste[1] = BITFIELD_SET(STRTAB_STE_1_S1DSS, STRTAB_STE_1_S1DSS_SSID0) |
             BITFIELD_SET(STRTAB_STE_1_S1CIR, STRTAB_STE_1_S1C_CACHE_WBRA) |
             BITFIELD_SET(STRTAB_STE_1_S1COR, STRTAB_STE_1_S1C_CACHE_WBRA) |
             BITFIELD_SET(STRTAB_STE_1_S1CSH, SMMU_SH_ISH) |
             BITFIELD_SET(STRTAB_STE_1_EATS, 0x1);

        val |= (stage1_cfg->cdcfg.cdtab_phys & (STRTAB_STE_0_S1CONTEXTPTR_MASK << STRTAB_STE_0_S1CONTEXTPTR_SHIFT)) |
            BITFIELD_SET(STRTAB_STE_0_CONFIG, STRTAB_STE_0_CONFIG_S1_TRANS) |
            BITFIELD_SET(STRTAB_STE_0_S1CDMAX, stage1_cfg->s1cdmax) |
            BITFIELD_SET(STRTAB_STE_0_S1FMT, stage1_cfg->s1fmt);
    }

    ste[0] = val;
}

static uint32_t smmu_strtab_init_linear(smmu_dev_t *smmu)
{
    uint64_t *ste;
    uint32_t size, i;
    smmu_strtab_config_t *cfg = &smmu->strtab_cfg;

    size = (1 << smmu->strtab_sid_bits) * (STRTAB_STE_DWORDS << 3);
    size = (1 << smmu->sid_bits) * (STRTAB_STE_DWORDS << 3);
#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    cfg->strtab_ptr = smmu_sim_alloc_aligned_zeroed(size);
#else
    cfg->strtab_ptr = val_memory_calloc(2, size);
#endif
    if (!cfg->strtab_ptr) {
        val_print(ACS_PRINT_ERR, " Failed to allocate linear stream table.     ", 0);
        return 0;
    }

#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    cfg->strtab_phys = (uint64_t)val_memory_virt_to_phys(cfg->strtab_ptr);
    cfg->strtab64 = (uint64_t *)cfg->strtab_ptr;
#else
    cfg->strtab_phys = align_to_size((uint64_t)val_memory_virt_to_phys(cfg->strtab_ptr), size);
    cfg->strtab64 = (uint64_t *)align_to_size((uint64_t)cfg->strtab_ptr, size);
    cfg->l1_ent_count = 1 << smmu->strtab_sid_bits;
#endif
    cfg->l1_ent_count = 1 << smmu->sid_bits;
    cfg->strtab_base_cfg = BITFIELD_SET(STRTAB_BASE_CFG_FMT, STRTAB_BASE_CFG_FMT_LINEAR) |
                           BITFIELD_SET(STRTAB_BASE_CFG_LOG2SIZE, smmu->strtab_sid_bits);

    for (ste = cfg->strtab64, i = 0; i < cfg->l1_ent_count; ++i, ste += STRTAB_STE_DWORDS)
        smmu_strtab_write_ste(NULL, ste);
    return 1;
}

static uint32_t smmu_cmd_queue_init(smmu_dev_t *smmu)
{
    smmu_cmd_queue_t *cmdq = &smmu->cmdq;
    uint64_t cmdq_size;

#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    /*
     * ACS only ever has up to four outstanding CMDQ entries before polling.
     * Cap the simulation queue depth to 8 entries so we avoid provisioning
     * and zeroing the full hardware-advertised queue in CSS simulation.
     */
    if (cmdq->queue.log2nent > 3)
        cmdq->queue.log2nent = 3;
#endif

    cmdq_size = ((1ULL << cmdq->queue.log2nent) * CMDQ_DWORDS_PER_ENT) << 3;
    cmdq_size = (cmdq_size < 32)?32:cmdq_size;
#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    cmdq->base_ptr = smmu_sim_alloc_aligned_zeroed((uint32_t)cmdq_size);
#else
    cmdq->base_ptr = val_memory_calloc(2, cmdq_size);
#endif
    if (!cmdq->base_ptr) {
        val_print(ACS_PRINT_ERR, " Failed to allocate queue struct.     ", 0);
        return 0;
    }
#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    cmdq->base_phys = (uint64_t)val_memory_virt_to_phys(cmdq->base_ptr);
#else
    cmdq->base_phys = align_to_size((uint64_t)val_memory_virt_to_phys(cmdq->base_ptr), cmdq_size);
#endif

#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    cmdq->base = (uint8_t *)cmdq->base_ptr;
#else
    cmdq->base = (uint8_t *)align_to_size((uint64_t)cmdq->base_ptr, cmdq_size);
#endif

    cmdq->prod_reg = (uint32_t *)(smmu->base + SMMU_CMDQ_PROD_OFFSET);
    cmdq->cons_reg = (uint32_t *)(smmu->base + SMMU_CMDQ_CONS_OFFSET);
    cmdq->entry_size = CMDQ_DWORDS_PER_ENT << 3;

    cmdq->queue_base = QUEUE_BASE_RWA |
                       (cmdq->base_phys & (QUEUE_BASE_ADDR_MASK << QUEUE_BASE_ADDR_SHIFT)) |
                       BITFIELD_SET(QUEUE_BASE_LOG2SIZE, cmdq->queue.log2nent);

    cmdq->queue.prod = cmdq->queue.cons = 0;
    return 1;
}

static uint32_t smmu_evnt_queue_init(smmu_dev_t *smmu)
{
    smmu_evnt_queue_t *evntq = &smmu->evntq;
    uint64_t evntq_size;

#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    /*
     * The ACS init flow does not need a deep event queue in simulation.
     * Cap the modeled depth so allocation and zeroing stay fast.
     */
    if (evntq->queue.log2nent > 3)
        evntq->queue.log2nent = 3;
#endif

    evntq_size = ((1ULL << evntq->queue.log2nent) * EVNTQ_DWORDS_PER_ENT) << 3;
    evntq_size = (evntq_size < 64) ? 64 : evntq_size;
#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    evntq->base_ptr = smmu_sim_alloc_aligned_zeroed((uint32_t)evntq_size);
#else
    evntq->base_ptr = val_memory_calloc(2, evntq_size);
#endif
    if (!evntq->base_ptr) {
        val_print(ACS_PRINT_ERR, " Failed to allocate event queue struct.     ", 0);
        return 0;
    }
#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    evntq->base_phys = (uint64_t)val_memory_virt_to_phys(evntq->base_ptr);
    evntq->base = (uint8_t *)evntq->base_ptr;
#else
    evntq->base_phys = align_to_size(
                            (uint64_t)val_memory_virt_to_phys(evntq->base_ptr),
                            evntq_size);
    evntq->base = (uint8_t *)align_to_size((uint64_t)evntq->base_ptr, evntq_size);
#endif

    evntq->prod_reg = (uint32_t *)(smmu->page1_base + SMMU_EVNTQ_PROD_OFFSET);
    evntq->cons_reg = (uint32_t *)(smmu->page1_base + SMMU_EVNTQ_CONS_OFFSET);
    evntq->entry_size = EVNTQ_DWORDS_PER_ENT << 3;

    evntq->queue_base = QUEUE_BASE_RWA |
                        (evntq->base_phys & (QUEUE_BASE_ADDR_MASK << QUEUE_BASE_ADDR_SHIFT)) |
                        BITFIELD_SET(QUEUE_BASE_LOG2SIZE, evntq->queue.log2nent);

    evntq->queue.prod = evntq->queue.cons = 0;
    return 1;
}

static void smmu_free_strtab(smmu_dev_t *smmu)
{
    uint32_t i;

    smmu_strtab_config_t *cfg = &smmu->strtab_cfg;

    if (cfg->strtab_ptr == NULL)
        return;
    if (smmu->supported.st_level_2lvl &&
        cfg->l1_desc != NULL)
    {
        for (i = 0; i < cfg->l1_ent_count; ++i)
        {
            if (cfg->l1_desc[i].l2ptr != NULL)
                val_memory_free(cfg->l1_desc[i].l2ptr);
        }
        val_memory_free(cfg->l1_desc);
    }
    val_memory_free(cfg->strtab_ptr);
}

/* Stream table manipulation functions */
static int smmu_sid_in_range(const smmu_dev_t *smmu, uint32_t sid)
{
    return smmu != NULL && smmu->sid_bits <= 32u && smmu->strtab_sid_bits <= 32u &&
           (uint64_t)sid < (1ull << smmu->sid_bits) &&
           (uint64_t)sid < (1ull << smmu->strtab_sid_bits);
}

static void
smmu_strtab_write_level1_desc(uint64_t *dst, smmu_strtab_l1_desc_t *desc)
{
    uint64_t val = 0;

    val |= BITFIELD_SET(STRTAB_L1_DESC_SPAN, desc->span);
    val |= desc->l2desc_phys & (STRTAB_L1_DESC_L2PTR_MASK << STRTAB_L1_DESC_L2PTR_SHIFT);
    *dst = val;
}

static int smmu_strtab_init_level2(smmu_dev_t *smmu, uint32_t sid)
{
    uint64_t size, *ste;
    void *strtab;
    int i;
    smmu_strtab_config_t *cfg;
    smmu_strtab_l1_desc_t *desc;

    if (!smmu_sid_in_range(smmu, sid) || !smmu->supported.st_level_2lvl)
        return 0;

    cfg = &smmu->strtab_cfg;
    if (cfg->strtab64 == NULL || cfg->l1_desc == NULL ||
        (sid >> STRTAB_SPLIT) >= cfg->l1_ent_count)
        return 0;

    desc = &cfg->l1_desc[sid >> STRTAB_SPLIT];

    if (desc->l2ptr)
        return desc->l2desc64 != NULL;

    size = (1 << STRTAB_SPLIT) * STRTAB_STE_DWORDS * BYTES_PER_DWORD;
    strtab = &cfg->strtab64[(sid >> STRTAB_SPLIT) * STRTAB_L1_DESC_DWORDS];

    desc->span = STRTAB_SPLIT + 1;
#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    desc->l2ptr = smmu_sim_alloc_aligned_zeroed((uint32_t)size);
#else
    desc->l2ptr = val_memory_calloc(2, size);
#endif
    if (!desc->l2ptr) {
        val_print(ACS_PRINT_ERR, "	failed to allocate l2 stream table for SID %u	", sid);
        return 0;
    }
#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    desc->l2desc_phys = (uint64_t)val_memory_virt_to_phys(desc->l2ptr);
    desc->l2desc64 = (uint64_t *)desc->l2ptr;
#else
    desc->l2desc_phys = align_to_size((uint64_t)val_memory_virt_to_phys(desc->l2ptr), size);
    desc->l2desc64 = (uint64_t *)align_to_size((uint64_t)desc->l2ptr, size);
#endif

    for (ste = desc->l2desc64, i = 0; i < (1 << STRTAB_SPLIT); ++i, ste += STRTAB_STE_DWORDS)
        smmu_strtab_write_ste(NULL, ste);
    smmu_strtab_write_level1_desc(strtab, desc);
    return 1;
}

static int smmu_strtab_init_level1(smmu_dev_t *smmu)
{
    smmu_strtab_config_t *cfg = &smmu->strtab_cfg;

    cfg->l1_desc = val_memory_calloc(cfg->l1_ent_count, sizeof(*cfg->l1_desc));

    if (!cfg->l1_desc) {
        val_print(ACS_PRINT_ERR, " failed to allocate l1 stream table desc     ", 0);
        return 0;
    }

    return 1;
}

static int smmu_strtab_init_2level(smmu_dev_t *smmu)
{
    uint32_t log2size, l1_tbl_size;
    smmu_strtab_config_t *cfg = &smmu->strtab_cfg;
    int ret;

    log2size = smmu->strtab_sid_bits - STRTAB_SPLIT;
    cfg->l1_ent_count = 1 << log2size;

    log2size += STRTAB_SPLIT;

    l1_tbl_size = cfg->l1_ent_count * STRTAB_L1_DESC_SIZE;
#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    cfg->strtab_ptr = smmu_sim_alloc_aligned_zeroed(l1_tbl_size);
#else
    cfg->strtab_ptr = val_memory_alloc(2 * l1_tbl_size);
#endif
    if (!cfg->strtab_ptr) {
        val_print(ACS_PRINT_ERR, " failed to allocate l1 stream table     ", 0);
        return 0;
    }

#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    cfg->strtab_phys = (uint64_t)val_memory_virt_to_phys(cfg->strtab_ptr);
    cfg->strtab64 = (uint64_t *)cfg->strtab_ptr;
#else
    cfg->strtab_phys = align_to_size((uint64_t)val_memory_virt_to_phys(cfg->strtab_ptr), l1_tbl_size);
    cfg->strtab64 = (uint64_t *)align_to_size((uint64_t)cfg->strtab_ptr, l1_tbl_size);
#endif
    cfg->strtab_base_cfg = BITFIELD_SET(STRTAB_BASE_CFG_FMT, STRTAB_BASE_CFG_FMT_2LVL) |
                           BITFIELD_SET(STRTAB_BASE_CFG_LOG2SIZE, log2size) |
                           BITFIELD_SET(STRTAB_BASE_CFG_SPLIT, STRTAB_SPLIT);

    ret = smmu_strtab_init_level1(smmu);
    if (!ret) {
        val_memory_free(cfg->strtab_ptr);
        return 0;
    }
    return 1;
}

static uint32_t smmu_strtab_init(smmu_dev_t *smmu)
{
    uint64_t data;
    int ret;

    if (smmu->supported.st_level_2lvl)
        ret = smmu_strtab_init_2level(smmu);
    else
        ret = smmu_strtab_init_linear(smmu);

    if (!ret) {
        val_print(ACS_PRINT_ERR, " Stream table init failed     ", 0);
        return ret;
    }

    /* Set the strtab base address */
    data = smmu->strtab_cfg.strtab_phys & (STRTAB_BASE_ADDR_MASK << STRTAB_BASE_ADDR_SHIFT);
    data |= STRTAB_BASE_RA;
    smmu->strtab_cfg.strtab_base = data;

    return 1;
}

static int smmu_reg_write_sync(smmu_dev_t *smmu, uint32_t val,
                   unsigned int reg_off, unsigned int ack_off)
{
#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    uint64_t timeout = 0x100000;
#else
    uint64_t timeout = 0x1000000;
#endif
    uint32_t reg;

    val_mmio_write(smmu->base + reg_off, val);

    while (timeout--) {
        reg = val_mmio_read(smmu->base + ack_off);
        if (reg == val)
            return 0;
    }

#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    /*
     * Some CSS simulation models update CR0 but never mirror the same value
     * into CR0ACK for queue enable transitions. If CR0 itself reflects the
     * requested value, continue and let the subsequent CMDQ poll determine
     * whether the queue is actually operational.
     */
    if ((reg_off == SMMU_CR0_OFFSET) && (ack_off == SMMU_CR0ACK_OFFSET)) {
        reg = val_mmio_read(smmu->base + reg_off);
        if (reg == val) {
            smmu_trace_step(smmu, "CR0ACK timeout, using CR0 readback\n");
            val_print(ACS_PRINT_WARN, " CR0ACK did not mirror 0x%x", val);
            return 0;
        }
    }
#endif

    smmu_trace_step(smmu, "register write/ack timeout\n");
    val_print(ACS_PRINT_ERR, " reg_off = 0x%x", reg_off);
    val_print(ACS_PRINT_ERR, " ack_off = 0x%x", ack_off);
    val_print(ACS_PRINT_ERR, " expected = 0x%x", val);
    val_print(ACS_PRINT_ERR, " observed = 0x%x", val_mmio_read(smmu->base + ack_off));
    val_print(ACS_PRINT_ERR, " cr0 = 0x%x", val_mmio_read(smmu->base + SMMU_CR0_OFFSET));
    val_print(ACS_PRINT_ERR, " cr0ack = 0x%x", val_mmio_read(smmu->base + SMMU_CR0ACK_OFFSET));
    val_print(ACS_PRINT_ERR, " gerror = 0x%x", val_mmio_read(smmu->base + SMMU_GERROR_OFFSET));
    val_print(ACS_PRINT_ERR, " gerrorn = 0x%x", val_mmio_read(smmu->base + SMMU_GERRORN_OFFSET));
    return 1;
}

static int smmu_dev_disable(smmu_dev_t *smmu)
{
    int ret;

    ret = smmu_reg_write_sync(smmu, 0, SMMU_CR0_OFFSET, SMMU_CR0ACK_OFFSET);
    if (ret)
        val_print(ACS_PRINT_ERR, " failed to clear cr0     ", 0);

    return ret;
}

static int smmu_tlbi_cfgi(smmu_dev_t *smmu)
{
    /* Invalidate any cached configuration */
    smmu_trace_step(smmu, "tlbi: issue CFGI_ALL\n");
    if (smmu_cmdq_issue_cmd(smmu, CMDQ_OP_CFGI_ALL))
    {
        smmu_trace_step(smmu, "tlbi: CFGI_ALL issue failed\n");
        return -1;
    }
    if (smmu->supported.hyp)
    {
        smmu_trace_step(smmu, "tlbi: issue TLBI_EL2_ALL\n");
        if (smmu_cmdq_issue_cmd(smmu, CMDQ_OP_TLBI_EL2_ALL))
        {
            smmu_trace_step(smmu, "tlbi: TLBI_EL2_ALL issue failed\n");
            return -1;
        }
    }
    smmu_trace_step(smmu, "tlbi: issue TLBI_NSNH_ALL\n");
    if (smmu_cmdq_issue_cmd(smmu, CMDQ_OP_TLBI_NSNH_ALL))
    {
        smmu_trace_step(smmu, "tlbi: TLBI_NSNH_ALL issue failed\n");
        return -1;
    }
    smmu_trace_step(smmu, "tlbi: issue CMD_SYNC\n");
    if (smmu_cmdq_issue_cmd(smmu, CMDQ_OP_CMD_SYNC))
    {
        smmu_trace_step(smmu, "tlbi: CMD_SYNC issue failed\n");
        return -1;
    }

    smmu_trace_step(smmu, "tlbi: poll until consumed\n");
    return smmu_cmdq_poll_until_consumed(smmu);
}

static int smmu_reset(smmu_dev_t *smmu)
{
    int ret;
    uint32_t cr0;
    uint32_t data;
    uint32_t en;

    smmu_trace_step(smmu, "reset start\n");
    smmu_trace_step(smmu, "reset: clear CR0\n");
    cr0 = val_mmio_read(smmu->base + SMMU_CR0_OFFSET);
    cr0 &= ~((uint32_t)(CR0_CMDQEN | CR0_EVNTQEN | CR0_SMMUEN));
    ret = smmu_reg_write_sync(smmu, cr0, SMMU_CR0_OFFSET, SMMU_CR0ACK_OFFSET);
    if (ret) {
        val_print(ACS_PRINT_ERR, " failed to clear SMMU_CR0     ", 0);
        return ret;
    }

    smmu_trace_step(smmu, "reset: program CR1/CR2\n");
    data = BITFIELD_SET(CR1_TABLE_SH,  SMMU_SH_ISH) | BITFIELD_SET(CR1_QUEUE_SH, SMMU_SH_ISH) |
           BITFIELD_SET(CR1_TABLE_IC, CR1_CACHE_WB) | BITFIELD_SET(CR1_QUEUE_IC, CR1_CACHE_WB) |
           BITFIELD_SET(CR1_TABLE_OC, CR1_CACHE_WB) | BITFIELD_SET(CR1_QUEUE_OC, CR1_CACHE_WB);
    val_mmio_write(smmu->base + SMMU_CR1_OFFSET, data);

    data = val_mmio_read(smmu->base + SMMU_CR2_OFFSET);
    data |= CR2_E2H;
    val_mmio_write(smmu->base + SMMU_CR2_OFFSET, data);

    smmu_trace_step(smmu, "reset: program STRTAB\n");
    val_mmio_write64(smmu->base + SMMU_STRTAB_BASE_OFFSET, smmu->strtab_cfg.strtab_base);
    val_mmio_write(smmu->base + SMMU_STRTAB_BASE_CFG_OFFSET,
            smmu->strtab_cfg.strtab_base_cfg);

    smmu_trace_step(smmu, "reset: program CMDQ\n");
    val_mmio_write64(smmu->base + SMMU_CMDQ_BASE_OFFSET, smmu->cmdq.queue_base);
    val_mmio_write(smmu->base + SMMU_CMDQ_PROD_OFFSET, smmu->cmdq.queue.prod);
    val_mmio_write(smmu->base + SMMU_CMDQ_CONS_OFFSET, smmu->cmdq.queue.cons);

    smmu_trace_step(smmu, "reset: program EVTQ\n");
    val_mmio_write64(smmu->base + SMMU_EVNTQ_BASE_OFFSET, smmu->evntq.queue_base);
    val_mmio_write(smmu->page1_base + SMMU_EVNTQ_PROD_OFFSET, smmu->evntq.queue.prod);
    val_mmio_write(smmu->page1_base + SMMU_EVNTQ_CONS_OFFSET, smmu->evntq.queue.cons);

    smmu_trace_step(smmu, "reset: enable CMDQ\n");
    en = val_mmio_read(smmu->base + SMMU_CR0_OFFSET);
    en |= CR0_CMDQEN;
    ret = smmu_reg_write_sync(smmu, en, SMMU_CR0_OFFSET,
                      SMMU_CR0ACK_OFFSET);
    if (ret) {
        val_print(ACS_PRINT_ERR, " failed to enable command queue     ", 0);
        return ret;
    }

    smmu_trace_step(smmu, "reset: enable EVTQ\n");
    en = val_mmio_read(smmu->base + SMMU_CR0_OFFSET);
    en |= CR0_EVNTQEN;
    ret = smmu_reg_write_sync(smmu, en, SMMU_CR0_OFFSET,
                      SMMU_CR0ACK_OFFSET);
    if (ret) {
        val_print(ACS_PRINT_ERR, " failed to enable event queue     ", 0);
        return ret;
    }

#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    smmu_trace_step(smmu, "reset: enable SMMU\n");
    en = val_mmio_read(smmu->base + SMMU_CR0_OFFSET);
    en |= CR0_SMMUEN;
    ret = smmu_reg_write_sync(smmu, en, SMMU_CR0_OFFSET,
                      SMMU_CR0ACK_OFFSET);
    if (ret) {
        val_print(ACS_PRINT_ERR, " failed to enable SMMU     ", 0);
        return ret;
    }

    /*
     * Fresh reset means there are no pre-existing cached STE/CD entries to
     * invalidate yet. CMDQ invalidate in reset is
     * the common stall point, so skip that one in bare-metal simulation and
     * rely on the later map/unmap invalidations when real tables are updated.
     */
    smmu_trace_step(smmu, "reset: skip initial cfg/TLB invalidate\n");
#else
    smmu_trace_step(smmu, "reset: invalidate cfg/TLB\n");
    smmu_tlbi_cfgi(smmu);

    smmu_trace_step(smmu, "reset: enable SMMU\n");
    en = val_mmio_read(smmu->base + SMMU_CR0_OFFSET);
    en |= CR0_SMMUEN;
    ret = smmu_reg_write_sync(smmu, en, SMMU_CR0_OFFSET,
                      SMMU_CR0ACK_OFFSET);
    if (ret) {
        val_print(ACS_PRINT_ERR, " failed to enable SMMU     ", 0);
        return ret;
    }
#endif

    smmu_trace_step(smmu, "reset complete\n");
    return 1;
}

uint32_t smmu_set_state(uint32_t smmu_index, uint32_t en)
{
    smmu_dev_t *smmu;
    uint32_t cr0_val, gbpa_val;
    int ret;

    if (smmu_index >= g_num_smmus)
    {
        val_print(ACS_PRINT_ERR, " smmu_set_state: invalid smmu index    ", 0);
        return 1;
    }

    smmu = &g_smmu[smmu_index];
    if (smmu->base == 0)
    {
        val_print(ACS_PRINT_ERR, " smmu_set_state: smmu unsupported     ", 0);
        return 1;
    }

    /* Complete the bypass update before disabling translation to avoid aborting traffic. */
    if (!en) {
        if (val_smmu_read_gbpa(smmu->base, &gbpa_val) ||
            val_smmu_write_gbpa(smmu->base, gbpa_val & ~SMMUv3_GBPA_ABORT)) {
            val_print(ACS_PRINT_ERR, " smmu_set_state: failed to enable SMMU bypass     ", 0);
            return 1;
        }
    }

    cr0_val = val_mmio_read(smmu->base + SMMU_CR0_OFFSET);

    if (en)
        cr0_val |= (uint32_t)CR0_SMMUEN;
    else
        cr0_val &= ~((uint32_t)CR0_SMMUEN);

    ret = smmu_reg_write_sync(smmu, cr0_val, SMMU_CR0_OFFSET,
                      SMMU_CR0ACK_OFFSET);
    if (ret)
    {
        val_print(ACS_PRINT_ERR, " smmu_set_state: failed to set SMMU state     ", 0);
        return ret;
    }
    return 0;
}

/**
  @brief Disable Non-secure SMMU translations and allow bypass traffic.
         The caller must quiesce DMA before changing bypass attributes.
  @param smmu_index - Index of SMMU in global SMMU table.
  @return status
**/
uint32_t
val_smmu_disable(uint32_t smmu_index)
{
  return smmu_set_state(smmu_index, 0);
}

/**
  @brief Enable SMMU translations
  @param smmu_index - Index of SMMU in global SMMU table.
  @return status
**/
uint32_t
val_smmu_enable(uint32_t smmu_index)
{
  return smmu_set_state(smmu_index, 1);
}

static uint32_t smmu_probe(smmu_dev_t *smmu)
{
    uint32_t data;

    smmu_trace_step(smmu, "probe start\n");
    data = val_mmio_read(smmu->base + SMMU_IDR0_OFFSET);
    val_print(ACS_PRINT_INFO, "\n ACS SMMU IDR0 raw = 0x%x", data);

    if (BITFIELD_GET(IDR0_ST_LEVEL, data) == IDR0_ST_LEVEL_2LVL)
        smmu->supported.st_level_2lvl = 1;

    if (data & IDR0_CD2L)
        smmu->supported.cd2l = 1;

    if (data & IDR0_HYP)
        smmu->supported.hyp = 1;

    if (data & IDR0_S1P)
        smmu->supported.s1p = 1;

    if (data & IDR0_S2P)
        smmu->supported.s2p = 1;

    if (!(data & (IDR0_S1P | IDR0_S2P))) {
        val_print(ACS_PRINT_ERR, " no translation support!     ", 0);
        return 0;
    }

    switch (BITFIELD_GET(IDR0_TTF, data)) {
    case IDR0_TTF_AARCH32_64:
        smmu->ias = 40;
    case IDR0_TTF_AARCH64:
        break;
    default:
        val_print(ACS_PRINT_ERR, " AArch64 table format not supported!     ", 0);
        return 0;
    }

    data = val_mmio_read(smmu->base + SMMU_IDR1_OFFSET);
    if (data & (IDR1_TABLES_PRESET | IDR1_QUEUES_PRESET)) {
        val_print(ACS_PRINT_ERR, " fixed table base address not supported     ", 0);
        return 0;
    }

    smmu->cmdq.queue.log2nent = BITFIELD_GET(IDR1_CMDQS, data);
    if (smmu->cmdq.queue.log2nent > MAX_LOG2_CMD_QUEUE_SIZE)
        smmu->cmdq.queue.log2nent = MAX_LOG2_CMD_QUEUE_SIZE;
    smmu->evntq.queue.log2nent = BITFIELD_GET(IDR1_EVNTQS, data);

    /* SID/SSID sizes */
    smmu->sid_bits = BITFIELD_GET(IDR1_SIDSIZE, data);
    smmu->strtab_sid_bits = (uint32_t)val_get_smmu_strtab_bits();
    if (smmu->strtab_sid_bits > smmu->sid_bits)
        smmu->strtab_sid_bits = smmu->sid_bits;

    smmu->ssid_bits = BITFIELD_GET(IDR1_SSIDSIZE, data);

    val_print(ACS_PRINT_INFO, " ssid_bits = %d", smmu->ssid_bits);
    val_print(ACS_PRINT_INFO, " sid_bits = %d", smmu->sid_bits);
    val_print(ACS_PRINT_INFO, " strtab_sid_bits = %d", smmu->strtab_sid_bits);
    val_print(ACS_PRINT_INFO, "\n ACS SMMU IDR1 raw = 0x%x", data);
    val_print(ACS_PRINT_INFO, "\n ACS SMMU cmdq log2nent = %d", smmu->cmdq.queue.log2nent);
    val_print(ACS_PRINT_INFO, "\n ACS SMMU evntq log2nent = %d", smmu->evntq.queue.log2nent);

#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    /*
     * simulation exercises PCIe requester IDs as Stream IDs, so 16 SID bits
     * are sufficient. Some simulation models advertise a much wider SIDSIZE,
     * which causes ACS to over-provision the stream table and exhaust the
     * reserved heap before any real mappings are created.
     */
    if (smmu->sid_bits > 16)
        smmu->sid_bits = 16;
#endif

    val_print(ACS_PRINT_INFO, "\n ACS SMMU ssid_bits = %d", smmu->ssid_bits);
    val_print(ACS_PRINT_INFO, "\n ACS SMMU sid_bits = %d", smmu->sid_bits);

    if (smmu->strtab_sid_bits <= STRTAB_SPLIT)
        smmu->supported.st_level_2lvl = 0;

    /* IDR5 */
    data = val_mmio_read(smmu->base + SMMU_IDR5_OFFSET);

    if (BITFIELD_GET(IDR5_OAS, data) >= SMMU_OAS_MAX_IDX) {
        val_print(ACS_PRINT_ERR, " Unknown output address size     ", 0);
        return 0;
    }
    smmu->oas = smmu_oas[BITFIELD_GET(IDR5_OAS, data)];
    smmu->ias = get_max(smmu->ias, smmu->oas);

    val_print(ACS_PRINT_INFO, "\n ACS SMMU ias = %d", smmu->ias);
    val_print(ACS_PRINT_INFO, "\n ACS SMMU oas = %d", smmu->oas);
    smmu_trace_step(smmu, "probe complete\n");

    return 1;
}

static uint64_t *smmu_strtab_get_ste_for_sid(smmu_dev_t *smmu, uint32_t sid)
{
    smmu_strtab_config_t *cfg;
    smmu_strtab_l1_desc_t *l1_desc;

    if (!smmu_sid_in_range(smmu, sid))
        return NULL;

    cfg = &smmu->strtab_cfg;
    if (cfg->strtab64 == NULL)
        return NULL;

    if (!smmu->supported.st_level_2lvl) {
        if (sid >= cfg->l1_ent_count)
            return NULL;
        return &cfg->strtab64[(uint64_t)sid * STRTAB_STE_DWORDS];
    }

    if (cfg->l1_desc == NULL || (sid >> STRTAB_SPLIT) >= cfg->l1_ent_count)
        return NULL;

    l1_desc = &cfg->l1_desc[sid >> STRTAB_SPLIT];
    if (l1_desc->l2desc64 == NULL)
        return NULL;
    return &l1_desc->l2desc64[((sid & ((1 << STRTAB_SPLIT) - 1)) * STRTAB_STE_DWORDS)];
}

static void dump_strtab(uint64_t *ste)
{
    int i;

    for (i = 0; i < 8; i++) {
        val_print(ACS_PRINT_INFO, " ste[%d] = ", i);
        val_print(ACS_PRINT_INFO, "%p", ste[i]);
    }
}

static void dump_cdtab(uint64_t *ctx_desc)
{
    int i;

    for (i = 0; i < 8; i++) {
        val_print(ACS_PRINT_INFO, " ctx_desc[%d] = ", i);
        val_print(ACS_PRINT_INFO, "%llx", ctx_desc[i]);
    }
}

static void smmu_cdtab_write_l1_desc(uint64_t *dst,
                      smmu_cdtab_l1_ctx_desc_t *l1_desc)
{
    uint64_t val = (l1_desc->l2desc_phys &
          (CDTAB_L1_DESC_L2PTR_MASK << CDTAB_L1_DESC_L2PTR_SHIFT)) | CDTAB_L1_DESC_V;

    *dst = val;
}

static int smmu_cdtab_alloc_leaf_table(smmu_cdtab_l1_ctx_desc_t *l1_desc)
{
    uint64_t size = CDTAB_L2_ENTRY_COUNT * (CDTAB_CD_DWORDS << 3);

#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    l1_desc->l2ptr = smmu_sim_alloc_aligned_zeroed((uint32_t)size);
#else
    l1_desc->l2ptr = val_memory_alloc(size*2);
#endif
    if (!l1_desc->l2ptr) {
        val_print(ACS_PRINT_ERR, " failed to allocate context descriptor table     ", 0);
        return 1;
    }
#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    l1_desc->l2desc_phys = (uint64_t)val_memory_virt_to_phys(l1_desc->l2ptr);
    l1_desc->l2desc64 = (uint64_t *)l1_desc->l2ptr;
#else
    l1_desc->l2desc_phys = align_to_size((uint64_t)val_memory_virt_to_phys(l1_desc->l2ptr), size);
    l1_desc->l2desc64 = (uint64_t *)align_to_size((uint64_t)l1_desc->l2ptr, size);
#endif
    return 0;
}

static uint64_t *smmu_cdtab_get_ctx_desc(smmu_master_t *master)
{
    smmu_cdtab_config_t *cdcfg = &master->stage1_config.cdcfg;
    smmu_cdtab_l1_ctx_desc_t *l1_desc;
    uint64_t *l1ptr;
    uint32_t idx;

    if (master->stage1_config.s1fmt == STRTAB_STE_0_S1FMT_LINEAR)
        return cdcfg->cdtab64 + master->ssid * CDTAB_CD_DWORDS;

    idx = master->ssid >> CDTAB_SPLIT;
    l1_desc = &cdcfg->l1_desc[idx];
    if (!l1_desc->l2ptr) {
        if (smmu_cdtab_alloc_leaf_table(l1_desc))
            return NULL;

        l1ptr = cdcfg->cdtab64 + idx * CDTAB_L1_DESC_DWORDS;
        smmu_cdtab_write_l1_desc(l1ptr, l1_desc);
    }
    idx = master->ssid & (CDTAB_L2_ENTRY_COUNT - 1);
    return l1_desc->l2desc64 + idx * CDTAB_CD_DWORDS;
}

static int smmu_cdtab_write_ctx_desc(smmu_master_t *master,
                   int ssid, smmu_cdtab_ctx_desc_t *cd)
{
    uint64_t val;
    uint64_t *cdptr;

    if (ssid >= (1 << master->stage1_config.s1cdmax))
    {
        val_print(ACS_PRINT_ERR, " smmu_cdtab_write_ctx_desc: ssid out of range     ", 0);
        return 0;
    }

    cdptr = smmu_cdtab_get_ctx_desc(master);
    if (!cdptr)
    {
        val_print(ACS_PRINT_ERR, " smmu_cdtab_write_ctx_desc: cdptr is NULL     ", 0);
        return 0;
    }

    cdptr[1] = cd->ttbr & CDTAB_CD_1_TTB0_MASK;
    cdptr[2] = 0;
    cdptr[3] = cd->mair;

    val = cd->tcr |
        CDTAB_CD_0_R | CDTAB_CD_0_A | CDTAB_CD_0_ASET |
        CDTAB_CD_0_AA64 |
        BITFIELD_SET(CDTAB_CD_0_ASID, cd->asid) |
        CDTAB_CD_0_V;

    cdptr[0] = val;
    dump_cdtab(cdptr);

    return 1;
}

static void smmu_cdtab_free(smmu_master_t *master)
{
    uint32_t i;
    smmu_stage1_config_t *cfg = &master->stage1_config;
    smmu_cdtab_config_t *cdcfg = &cfg->cdcfg;

    if (cdcfg->l1_desc != NULL)
    {
        for (i = 0; i < cdcfg->l1_ent_count; i++)
        {
            if (cdcfg->l1_desc[i].l2ptr != NULL)
                val_memory_free(cdcfg->l1_desc[i].l2ptr);

        }
        val_memory_free(cdcfg->l1_desc);
    }
    val_memory_free(cdcfg->cdtab_ptr);
    cdcfg->cdtab_ptr = NULL;
}

static int smmu_cdtab_alloc(smmu_master_t *master)
{
    uint64_t l1_tbl_size;
    uint64_t cdmax;
    smmu_stage1_config_t *cfg = &master->stage1_config;
    smmu_cdtab_config_t *cdcfg = &cfg->cdcfg;

    cdmax = 1 << cfg->s1cdmax;

    if (master->smmu->supported.cd2l && cdmax > CDTAB_L2_ENTRY_COUNT)
    {
        cfg->s1fmt = STRTAB_STE_0_S1FMT_64K_L2;
        cdcfg->l1_ent_count = (cdmax + CDTAB_L2_ENTRY_COUNT - 1)/CDTAB_L2_ENTRY_COUNT;

        cdcfg->l1_desc = val_memory_calloc(cdcfg->l1_ent_count, sizeof(*cdcfg->l1_desc));
        if (!cdcfg->l1_desc)
            return 0;

        l1_tbl_size = cdcfg->l1_ent_count * (CDTAB_L1_DESC_DWORDS << 3);
    } else {
        cfg->s1fmt = STRTAB_STE_0_S1FMT_LINEAR;
        cdcfg->l1_ent_count = cdmax;
        l1_tbl_size = cdmax * (CDTAB_CD_DWORDS << 3);
    }

#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    cdcfg->cdtab_ptr = smmu_sim_alloc_aligned_zeroed((uint32_t)l1_tbl_size);
#else
    cdcfg->cdtab_ptr = val_memory_calloc(2, l1_tbl_size);
#endif
    if (!cdcfg->cdtab_ptr) {
        val_print(ACS_PRINT_ERR, " smmu_cdtab_alloc: alloc failed     ", 0);
        return 0;
    }

#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)
    cdcfg->cdtab_phys = (uint64_t)val_memory_virt_to_phys(cdcfg->cdtab_ptr);
    cdcfg->cdtab64 = (uint64_t *)cdcfg->cdtab_ptr;
#else
    cdcfg->cdtab_phys = align_to_size((uint64_t)val_memory_virt_to_phys(cdcfg->cdtab_ptr), l1_tbl_size);
    cdcfg->cdtab64 = (uint64_t *)align_to_size((uint64_t)cdcfg->cdtab_ptr, l1_tbl_size);
#endif

    return 1;
}

static smmu_master_t *smmu_master_at(smmu_dev_t *smmu, uint32_t sid, uint32_t create)
{
    struct smmu_master_node *node = g_smmu_master_list_head;

    while (node != NULL)
    {
        if (node->master->sid == sid && node->master->smmu == smmu)
            return node->master;
        node = node->next;
    }
    if (!create)
        return NULL;
    node = val_memory_alloc(sizeof(struct smmu_master_node));
    if (node == NULL)
        return NULL;

    node->master = val_memory_calloc(1, sizeof(smmu_master_t));
    if (node->master == NULL)
    {
        val_memory_free(node);
        return NULL;
    }

    node->next = g_smmu_master_list_head;
    g_smmu_master_list_head = node;

    return node->master;
}

/* Only discard a new master before its STE has been published to the SMMU. */
static void smmu_master_discard(smmu_master_t *master)
{
    struct smmu_master_node **link = &g_smmu_master_list_head;
    struct smmu_master_node *node;

    while (*link != NULL)
    {
        node = *link;
        if (node->master == master)
        {
            *link = node->next;
            smmu_cdtab_free(master);
            val_memory_free(master);
            val_memory_free(node);
            return;
        }
        link = &node->next;
    }
}

/**
  @brief - 1. Determine if stage 1 or stage 2 translation is needed.
           2. Populate stage1 or stage2 configuration data structures. Create and populate
              context descriptor tables as well in case of stage 1 transalation.
           3. Get pointer to stream table entry corresponding to master stream id
           4. Populate the stream table entry, with stage1/2 configuration.
           5. Invalidate all SMMU config and tlb entries, so that stream table is accessed,
              at the next memory access from a master.
  @param master_attr - structured data about the master (like streamid, smmu index).
  @param pgt_desc - page table base and translation attributes
  @return status
**/
uint32_t val_smmu_map(smmu_master_attributes_t master_attr, pgt_descriptor_t pgt_desc)
{
    smmu_master_t *master;
    smmu_dev_t *smmu;
    uint64_t *ste;
    uint32_t new_master = 0;

    if (g_smmu == NULL)
        return 1;

    if (master_attr.smmu_index >= g_num_smmus)
    {
        val_print(ACS_PRINT_ERR, " val_smmu_map: invalid smmu index     ", 0);
        return 1;
    }

    smmu = &g_smmu[master_attr.smmu_index];
    if (smmu->base == 0)
    {
        val_print(ACS_PRINT_ERR, " val_smmu_map: smmu unsupported     ", 0);
        return 1;
    }

    if (!smmu_sid_in_range(smmu, master_attr.streamid))
    {
        val_print(ACS_PRINT_ERR, " SMMU SID %u outside supported stream table range     ",
                  master_attr.streamid);
        return 1;
    }

    if (master_attr.stage2 ? !smmu->supported.s2p : !smmu->supported.s1p)
        return 1;

    if (smmu->supported.st_level_2lvl) {
        if (!smmu_strtab_init_level2(smmu, master_attr.streamid))
        {
            val_print(ACS_PRINT_ERR, " SMMU L2 stream table init failed     ", 0);
            return 1;
        }
    }

    ste = smmu_strtab_get_ste_for_sid(smmu, master_attr.streamid);
    if (ste == NULL)
        return 1;

    master = smmu_master_at(smmu, master_attr.streamid, 0u);
    if (master == NULL)
    {
        master = smmu_master_at(smmu, master_attr.streamid, 1u);
        if (master == NULL)
            return 1;
        new_master = 1;
        master->smmu = smmu;
        master->sid = master_attr.streamid;
        master->ssid_bits = master_attr.ssid_bits;
    }

    /* Support for stage 1 and stage 2 translations in one stream table entry(STE)
     * This implementation only supports either stage 1 or stage 2 in one STE
     */
    if (master_attr.stage2)
    {
        master->stage = SMMU_STAGE_S2;
    }
    else
    {
        master->stage = SMMU_STAGE_S1;
        master->ssid = master_attr.substreamid;
    }

    if (master->stage == SMMU_STAGE_S2)
    {
        smmu_stage2_config_t *cfg = &master->stage2_config;

	cfg->vmid = 0;
        cfg->vttbr = pgt_desc.pgt_base;
        cfg->vtcr = BITFIELD_SET(STRTAB_STE_2_VTCR_S2T0SZ, pgt_desc.tcr.tsz) |
                    BITFIELD_SET(STRTAB_STE_2_VTCR_S2SL0, pgt_desc.tcr.sl) |
                    BITFIELD_SET(STRTAB_STE_2_VTCR_S2IR0, pgt_desc.tcr.irgn) |
                    BITFIELD_SET(STRTAB_STE_2_VTCR_S2OR0, pgt_desc.tcr.orgn) |
                    BITFIELD_SET(STRTAB_STE_2_VTCR_S2SH0, pgt_desc.tcr.sh) |
                    BITFIELD_SET(STRTAB_STE_2_VTCR_S2TG, pgt_desc.tcr.tg) |
                    BITFIELD_SET(STRTAB_STE_2_VTCR_S2PS, pgt_desc.tcr.ps);
    } else
    {
        smmu_stage1_config_t *cfg = &master->stage1_config;

        cfg->s1cdmax = master->ssid_bits;
        if (cfg->cdcfg.cdtab_ptr == NULL) {
            if (!smmu_cdtab_alloc(master))
                goto err_master;
        }

        cfg->cd.asid = 0;
        cfg->cd.ttbr = pgt_desc.pgt_base;
        cfg->cd.tcr  = BITFIELD_SET(CDTAB_CD_0_TCR_T0SZ, pgt_desc.tcr.tsz) |
                       BITFIELD_SET(CDTAB_CD_0_TCR_TG0, pgt_desc.tcr.tg) |
                       BITFIELD_SET(CDTAB_CD_0_TCR_IRGN0, pgt_desc.tcr.irgn) |
                       BITFIELD_SET(CDTAB_CD_0_TCR_ORGN0, pgt_desc.tcr.orgn) |
                       BITFIELD_SET(CDTAB_CD_0_TCR_SH0, pgt_desc.tcr.sh) |
                       BITFIELD_SET(CDTAB_CD_0_TCR_IPS, pgt_desc.tcr.ps) |
                       CDTAB_CD_0_TCR_EPD1 | CDTAB_CD_0_AA64;

        cfg->cd.mair  = pgt_desc.mair;

       if (!smmu_cdtab_write_ctx_desc(master, master->ssid, &cfg->cd))
            goto err_master;
    }

    smmu_strtab_write_ste(master, ste);
    dump_strtab(ste);

    return smmu_tlbi_cfgi(smmu) ? 1u : 0u;

err_master:
    if (new_master)
        smmu_master_discard(master);
    return 1;
}

/**
  @brief Detach a quiesced stream and release context tables after invalidation.
         The caller owns translation tables and may free them only on success.
  @return 0 on success (including an already detached stream), 1 on error.
**/
uint32_t val_smmu_unmap(smmu_master_attributes_t master_attr)
{
    smmu_master_t *master;
    smmu_dev_t *smmu;
    uint64_t *strtab;

    if (g_smmu == NULL || master_attr.smmu_index >= g_num_smmus)
        return 1;
    smmu = &g_smmu[master_attr.smmu_index];
    if (smmu->base == 0 || !smmu_sid_in_range(smmu, master_attr.streamid))
        return 1;

    /* A failed setup may never have attached this stream. Do not allocate here. */
    master = smmu_master_at(smmu, master_attr.streamid, 0u);
    if (master == NULL)
        return 0;

    strtab = smmu_strtab_get_ste_for_sid(smmu, master_attr.streamid);
    if (strtab == NULL)
        return 1;
    smmu_strtab_write_ste(NULL, strtab);

    /* Publish the abort STE, retire walkers, then release their backing memory. */
    ArmExecuteMemoryBarrier();
    if (smmu_tlbi_cfgi(smmu))
        return 1;
    smmu_cdtab_free(master);
    val_memory_set(master, sizeof(smmu_master_t), 0);
    return 0;
}

uint32_t smmu_init(smmu_dev_t *smmu)
{
    if (smmu->base == 0)
        return ACS_STATUS_ERR;

    smmu_trace_step(smmu, "init start\n");
    if (!smmu_probe(smmu))
        return ACS_STATUS_ERR;

    smmu_trace_step(smmu, "init: cmdq alloc\n");
    if (!smmu_cmd_queue_init(smmu))
        return ACS_STATUS_ERR;

    smmu_trace_step(smmu, "init: evntq alloc\n");
    if (!smmu_evnt_queue_init(smmu))
        return ACS_STATUS_ERR;

    smmu_trace_step(smmu, "init: strtab alloc\n");
    if (!smmu_strtab_init(smmu))
        return ACS_STATUS_ERR;

    smmu_trace_step(smmu, "init: reset\n");
    if (!smmu_reset(smmu))
        return ACS_STATUS_ERR;

    smmu_trace_step(smmu, "init complete\n");
    return 0;
}

/**
  @brief  Disable all SMMUs and free all associated memory
  @return void
**/
void val_smmu_stop(void)
{
    uint32_t i;
    smmu_dev_t *smmu;

    for (i = 0; i < g_num_smmus; i++)
    {
        smmu = &g_smmu[i];
        if (smmu->base == 0)
            continue;
        smmu_dev_disable(smmu);
        if (smmu->cmdq.base_ptr)
            val_memory_free(smmu->cmdq.base_ptr);
        if (smmu->evntq.base_ptr)
            val_memory_free(smmu->evntq.base_ptr);
        smmu_free_strtab(smmu);
    }
    val_memory_free(g_smmu);
}

/**
  @brief  Scan all available SMMUs in the system and initialize all v3.x SMMUs
  @return Initialzation status
**/
uint32_t val_smmu_init(void)
{
    uint32_t i;

    g_num_smmus = val_iovirt_get_smmu_info(SMMU_NUM_CTRL, 0);
    if (g_num_smmus == 0)
        return ACS_STATUS_ERR;

    g_smmu = val_memory_calloc(g_num_smmus, sizeof(smmu_dev_t));
    if (!g_smmu)
    {
        val_print(ACS_PRINT_ERR, " val_smmu_init: memory allocation failure     ", 0);
        return ACS_STATUS_ERR;
    }

    for (i = 0; i < g_num_smmus; ++i) {
        if (val_iovirt_get_smmu_info(SMMU_CTRL_ARCH_MAJOR_REV, i) != 3)
	    {
	        val_print(ACS_PRINT_ERR, " val_smmu_init: SMMUv3.x supported, skipping smmu %d", i);
            continue;
        }
        g_smmu[i].base = val_iovirt_get_smmu_info(SMMU_CTRL_BASE, i);
        g_smmu[i].page1_base = g_smmu[i].base + SMMU_PAGE1_BASE_OFFSET;
        val_print(ACS_PRINT_INFO, "\n ACS SMMU[%d]: discovered", i);
        val_print(ACS_PRINT_INFO, "\n ACS SMMU base = 0x%lx", g_smmu[i].base);
        val_print(ACS_PRINT_INFO, "\n ACS SMMU page1_base = 0x%lx", g_smmu[i].page1_base);
        if (smmu_init(&g_smmu[i]))
        {
            val_print(ACS_PRINT_ERR, " val_smmu_init: smmu %d init failed     ", i);
            g_smmu[i].base = 0;
            return ACS_STATUS_ERR;
        }
    }
    return 0;
}

/**
  @brief  Get info about SMMU features.
  @param type - ID of the info requested.
  @param smmu_index - Index of SMMU in global SMMU table.
  @return info value in 64-bit unsigned int.
**/
uint64_t
val_smmu_get_info(SMMU_INFO_e type, uint32_t smmu_index)
{
    smmu_dev_t *smmu;

    if (smmu_index >= g_num_smmus)
    {
        val_print(ACS_PRINT_ERR, " val_smmu_get_info: invalid smmu index(%d)       ", smmu_index);
        return 0;
    }
    smmu = &g_smmu[smmu_index];
    switch (type)
    {
        case SMMU_SSID_BITS:
            return smmu->ssid_bits;
        case SMMU_IN_ADDR_SIZE:
            return smmu->ias;
        case SMMU_OUT_ADDR_SIZE:
            return smmu->oas;
        default:
            return val_iovirt_get_smmu_info(type, smmu_index);
    }
}
