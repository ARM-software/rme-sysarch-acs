/** @file
 * Copyright (c) 2025-2026, Arm Limited or its affiliates. All rights reserved.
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

#include <val_el3_debug.h>
#include <val_el3_smmu.h>


BITFIELD_DECL(uint32_t, IDR0_ST_LEVEL, 28, 27)
BITFIELD_DECL(uint32_t, IDR0_TTF, 3, 2)
BITFIELD_DECL(uint32_t, IDR1_CMDQS, 25, 21)
BITFIELD_DECL(uint32_t, IDR1_EVTQS, 20, 16)
BITFIELD_DECL(uint32_t, IDR1_SSIDSIZE, 10, 6)
BITFIELD_DECL(uint32_t, IDR1_SIDSIZE, 5, 0)
BITFIELD_DECL(uint32_t, IDR5_OAS, 2, 0)
BITFIELD_DECL(uint32_t, CR1_TABLE_SH, 11, 10)
BITFIELD_DECL(uint32_t, CR1_TABLE_OC, 9, 8)
BITFIELD_DECL(uint32_t, CR1_TABLE_IC, 7, 6)
BITFIELD_DECL(uint32_t, CR1_QUEUE_SH, 5, 4)
BITFIELD_DECL(uint32_t, CR1_QUEUE_OC, 3, 2)
BITFIELD_DECL(uint32_t, CR1_QUEUE_IC, 1, 0)
BITFIELD_DECL(uint64_t, STRTAB_BASE_ADDR, 51, 6)
BITFIELD_DECL(uint32_t, STRTAB_BASE_CFG_FMT, 17, 16)
BITFIELD_DECL(uint32_t, STRTAB_BASE_CFG_SPLIT, 10, 6)
BITFIELD_DECL(uint32_t, STRTAB_BASE_CFG_LOG2SIZE, 5, 0)
BITFIELD_DECL(uint64_t, QUEUE_BASE_ADDR, 51, 5)
BITFIELD_DECL(uint64_t, QUEUE_BASE_LOG2SIZE, 4, 0)
BITFIELD_DECL(uint64_t, STRTAB_L1_DESC_SPAN, 4, 0)
BITFIELD_DECL(uint64_t, STRTAB_L1_DESC_L2PTR, 51, 6)
BITFIELD_DECL(uint64_t, STRTAB_STE_0_CONFIG, 3, 1)
BITFIELD_DECL(uint64_t, STRTAB_STE_0_S1FMT, 5, 4)
BITFIELD_DECL(uint64_t, STRTAB_STE_0_S1CONTEXTPTR, 51, 6)
BITFIELD_DECL(uint64_t, STRTAB_STE_0_S1CDMAX, 63, 59)
BITFIELD_DECL(uint64_t, STRTAB_STE_1_S1DSS, 1, 0)
BITFIELD_DECL(uint64_t, STRTAB_STE_1_S1CIR, 3, 2)
BITFIELD_DECL(uint64_t, STRTAB_STE_1_S1COR, 5, 4)
BITFIELD_DECL(uint64_t, STRTAB_STE_1_S1CSH, 7, 6)
BITFIELD_DECL(uint64_t, STRTAB_STE_1_EATS, 29, 28)
BITFIELD_DECL(uint64_t, STRTAB_STE_1_STRW, 31, 30)
BITFIELD_DECL(uint64_t, STRTAB_STE_1_SHCFG, 45, 44)
BITFIELD_DECL(uint64_t, STRTAB_STE_1_NSCFG, 47, 46)
BITFIELD_DECL(uint64_t, STRTAB_STE_2_S2VMID, 15, 0)
BITFIELD_DECL(uint64_t, STRTAB_STE_2_VTCR, 50, 32)
BITFIELD_DECL(uint64_t, STRTAB_STE_2_VTCR_S2T0SZ, 5, 0)
BITFIELD_DECL(uint64_t, STRTAB_STE_2_VTCR_S2SL0, 7, 6)
BITFIELD_DECL(uint64_t, STRTAB_STE_2_VTCR_S2IR0, 9, 8)
BITFIELD_DECL(uint64_t, STRTAB_STE_2_VTCR_S2OR0, 11, 10)
BITFIELD_DECL(uint64_t, STRTAB_STE_2_VTCR_S2SH0, 13, 12)
BITFIELD_DECL(uint64_t, STRTAB_STE_2_VTCR_S2TG, 15, 14)
BITFIELD_DECL(uint64_t, STRTAB_STE_2_VTCR_S2PS, 18, 16)
BITFIELD_DECL(uint64_t, CMDQ_0_OP, 7, 0)
BITFIELD_DECL(uint64_t, CMDQ_CFGI_1_RANGE, 4, 0)
BITFIELD_DECL(uint64_t, CDTAB_L1_DESC_L2PTR, 51, 12)
BITFIELD_DECL(uint64_t, CDTAB_CD_0_TCR_T0SZ, 5, 0)
BITFIELD_DECL(uint64_t, CDTAB_CD_0_TCR_TG0, 7, 6)
BITFIELD_DECL(uint64_t, CDTAB_CD_0_TCR_IRGN0, 9, 8)
BITFIELD_DECL(uint64_t, CDTAB_CD_0_TCR_ORGN0, 11, 10)
BITFIELD_DECL(uint64_t, CDTAB_CD_0_TCR_SH0, 13, 12)
BITFIELD_DECL(uint64_t, CDTAB_CD_0_TCR_IPS, 34, 32)
BITFIELD_DECL(uint64_t, CDTAB_CD_0_ASID, 63, 48)
BITFIELD_DECL(uint64_t, CDTAB_CD_1_TTB0, 51, 4)
BITFIELD_DECL(uint64_t, STRTAB_STE_3_S2TTB, 51, 4)

uint32_t smmu_oas[SMMU_OAS_MAX_IDX] = {32, 36, 40, 42, 44, 48, 52};
uint32_t dpt_l0dptsz[DPT_L0SZ_MAX_IDX] = {30, 0, 0, 0, 34, 0, 36, 0, 0, 39};
uint32_t l0dptsz_value[DPT_L0SZ_MAX_IDX] = {1, 0, 0, 0, 16, 0, 64, 0, 0, 512};
uint32_t dpt_dptgs[DPT_GS_MAX_IDX] = {0x1000, 0x10000, 0x4000, 0};
uint32_t dptgs_value[DPT_GS_MAX_IDX] = {4/1000000, 64/1000000, 16/1000000, 0};
uint32_t dpt_dptps[DPT_PS_MAX_IDX] = {32, 36, 40, 42, 44, 48, 52, 0};
uint32_t dptps_value[DPT_PS_MAX_IDX] = {4, 64, 1000, 4000, 16000, 256000, 4000000};

#define MAX_LOG2_CMD_QUEUE_SIZE 8U
#define MAX_LOG2_EVT_QUEUE_SIZE 7U

#define EVTQ_DWORDS_PER_ENT     4U
#define CMDQ_CONS_ERR_SHIFT     24U
#define CMDQ_CONS_ERR_MASK      (0x7FU << CMDQ_CONS_ERR_SHIFT)
#define CMDQ_CONS_ERR_NONE      0U
#define CMDQ_CONS_ERR_ILL       1U
#define CMDQ_CONS_ERR_ABT       2U
#define CMDQ_CONS_ERR_ATC_SYNC  3U
#define SMMU_GERROR_CMDQ_ERR    1U

smmu_dev_t *g_smmu;
uint32_t g_num_smmus;
uint32_t g_sid;

struct smmu_master_node {
    smmu_master_t *master;
    struct smmu_master_node *next;
};

struct smmu_master_node *g_smmu_master_list_head = NULL;

static uint64_t align_to_size(uint64_t addr,  uint64_t size)
{
    return ((size - (addr & (size-1)) + addr) & ~(size-1));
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

static uint32_t smmu_cmdq_cons_err(uint32_t cons)
{
    return (cons & CMDQ_CONS_ERR_MASK) >> CMDQ_CONS_ERR_SHIFT;
}

static const char *smmu_cmdq_err_name(uint32_t err)
{
    switch (err) {
    case CMDQ_CONS_ERR_NONE:
        return "NONE";
    case CMDQ_CONS_ERR_ILL:
        return "ILL";
    case CMDQ_CONS_ERR_ABT:
        return "ABT";
    case CMDQ_CONS_ERR_ATC_SYNC:
        return "ATC_INV_SYNC";
    default:
        return "UNKNOWN";
    }
}

static void smmu_cmdq_log_error(smmu_dev_t *smmu, uint32_t cons, const char *context)
{
    uint32_t err = smmu_cmdq_cons_err(cons);
    smmu_queue_type_t *cmdq = &smmu->cmd_type;
    uint32_t index = cons & ((0x1ul << cmdq->queue.log2nent) - 1);
    uint64_t *cmd = (uint64_t *)(cmdq->base + (index * cmdq->entry_size));

    ERROR("\n    SMMU CMDQ error during %s     ", context);
    ERROR("\n    CMDQ_CONS.ERR = 0x%02x (%s)     ", err, smmu_cmdq_err_name(err));
    ERROR("\n    prod_reg = 0x%08x     ", val_el3_mmio_read((uint64_t)cmdq->prod_reg));
    ERROR("\n    cons_reg = 0x%08x     ", cons);
    ERROR("\n    gerror   = 0x%08x     ",
          val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_GERROR)));
    ERROR("\n    gerrorn  = 0x%08x     ",
          val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_GERRORN)));
    ERROR("\n    cmdq_pa  = 0x%lx     ", cmdq->base_phys);
    ERROR("\n    cmdq_va  = 0x%lx     ", (uint64_t)cmdq->base);
    ERROR("\n    cmd_idx  = 0x%08x     ", index);
    ERROR("\n    cmd[0]   = 0x%lx     ", cmd[0]);
    ERROR("\n    cmd[1]   = 0x%lx     ", cmd[1]);
}

static int smmu_cmdq_check_error(smmu_dev_t *smmu, const char *context)
{
    uint32_t gerror = val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_GERROR));
    uint32_t gerrorn = val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_GERRORN));

    uint32_t cons;

    if ((gerror & SMMU_GERROR_CMDQ_ERR) == (gerrorn & SMMU_GERROR_CMDQ_ERR))
        return 0;

    cons = val_el3_mmio_read((uint64_t)smmu->cmd_type.cons_reg);
    smmu_cmdq_log_error(smmu, cons, context);

    gerrorn ^= SMMU_GERROR_CMDQ_ERR;
    val_el3_mmio_write(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_GERRORN), gerrorn);

    return -1;
}

static void smmu_configure_queue(smmu_dev_t *smmu, smmu_queue_type_t *queue,
                                 uint32_t base_offset, uint32_t cons_offset,
                                 uint32_t prod_offset)
{
    queue->cons_reg = (uint32_t *)(smmu->base + cons_offset);
    queue->prod_reg = (uint32_t *)(smmu->base + prod_offset);
    queue->queue.cons = 0;
    queue->queue.prod = 0;

    val_el3_mmio_write64(smmu->base + base_offset, queue->queue_base);
    val_el3_mmio_write((uint64_t)queue->cons_reg, 0);
    val_el3_mmio_write((uint64_t)queue->prod_reg, 0);
}

static int smmu_cmdq_build_cmd(uint64_t *cmd, uint8_t opcode)
{
    val_el3_memory_set(cmd, QUEUE_DWORDS_PER_ENT << 3, 0);
    cmd[0] |= BITFIELD_SET(CMDQ_0_OP, opcode);

    switch (opcode) {
    case CMDQ_OP_TLBI_EL2_ALL:
    case CMDQ_OP_TLBI_NSNH_ALL:
    case CMDQ_OP_DPTI_ALL:
    case CMDQ_OP_CMD_SYNC:
        break;
    case CMDQ_OP_CFGI_ALL:
        cmd[1] |= BITFIELD_SET(CMDQ_CFGI_1_RANGE, CMDQ_CFGI_1_ALL_STES);
        break;
    case CMDQ_OP_PREFETCH_CFG:
        cmd[0] |= ((unsigned long)((g_sid) & (CMD_SID_MASK)) << (CMD_SID_SHIFT));
        break;
    case CMDQ_OP_CFGI_STE:
        cmd[0] |= ((unsigned long)((g_sid) & (CMD_SID_MASK)) << (CMD_SID_SHIFT));
                cmd[1] = 1;
                break;
    default:
        ERROR("\n      Unsupported SMMU command 0x%x    ", opcode);
        return -1;
    }

    return 0;
}

static int smmu_cmdq_write_cmd(smmu_dev_t *smmu, uint64_t *cmd)
{
    uint32_t timeout = SMMU_CMDQ_POLL_TIMEOUT;
    int ret = 0, i;
    uint32_t hw_prod, hw_cons;
    uint64_t *cmd_dst;
    smmu_queue_type_t *cmdq = &smmu->cmd_type;

    smmu_queue_t queue = {
                .log2nent = cmdq->queue.log2nent,
            };

    do {
        hw_prod = val_el3_mmio_read((uint64_t)cmdq->prod_reg);
        hw_cons = val_el3_mmio_read((uint64_t)cmdq->cons_reg);
        if (smmu_cmdq_check_error(smmu, "enqueue"))
            return -1;
        queue.prod = hw_prod;
        queue.cons = hw_cons & ~CMDQ_CONS_ERR_MASK;
        if (!smmu_queue_full(&queue))
            break;
    } while (--timeout);

    if (!timeout) {
        ERROR("\n      SMMU CMD queue is full     ");
        return -1;
    }

    cmd_dst = (uint64_t *)(cmdq->base +
              ((queue.prod & ((0x1ull << queue.log2nent) - 1)) *
              (cmdq->entry_size)));
    for (i = 0; i < QUEUE_DWORDS_PER_ENT; ++i)
        cmd_dst[i] = cmd[i];
    for (i = 0; i < QUEUE_DWORDS_PER_ENT; ++i)
        val_el3_clean_cache(&cmd_dst[i]);
    queue.prod = smmu_cmdq_inc_prod(&queue);

    val_el3_mem_barrier();
    val_el3_mmio_write((uint64_t)cmdq->prod_reg, queue.prod);
    cmdq->queue.cons = hw_cons;
    cmdq->queue.prod = queue.prod;

    return ret;
}

static int smmu_cmdq_issue_cmd(smmu_dev_t *smmu,
                   uint8_t opcode)
{
    uint64_t cmd[QUEUE_DWORDS_PER_ENT];

    if (smmu_cmdq_build_cmd(cmd, opcode))
        return -1;

    return smmu_cmdq_write_cmd(smmu, cmd);
}

static int smmu_cmdq_poll_until_consumed(smmu_dev_t *smmu)
{
    uint32_t timeout = SMMU_CMDQ_POLL_TIMEOUT;
    smmu_queue_type_t *cmdq = &smmu->cmd_type;
    uint32_t cons;
    smmu_queue_t queue = {
                .log2nent = smmu->cmd_type.queue.log2nent,
                .prod = val_el3_mmio_read((uint64_t)smmu->cmd_type.prod_reg),
            };

    while (timeout > 0) {
        cons = val_el3_mmio_read((uint64_t)cmdq->cons_reg);
        if (smmu_cmdq_check_error(smmu, "poll"))
            return -1;

        /*
         * CMDQ_CONS.ERR is only meaningful while R_GERROR.CMDQ_ERR is active.
         * Queue logic only uses the consumer index and wrap bit.
         */
        queue.cons = cons & ~CMDQ_CONS_ERR_MASK;
        if (smmu_queue_empty(&queue))
            break;
        timeout--;
    }

    if (!timeout) {
        ERROR("\n    CMDQ poll timeout at 0x%08x     ", queue.prod);
        ERROR("\n    prod_reg = 0x%08x     ", val_el3_mmio_read((uint64_t)smmu->cmd_type.prod_reg));
        ERROR("\n    cons_reg = 0x%08x     ", val_el3_mmio_read((uint64_t)smmu->cmd_type.cons_reg));
        ERROR("\n    gerror   = 0x%08x     ",
              val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_GERROR)));
        return -1;
    }

    return 0;
}

static int smmu_tlbi_cached_ste(smmu_dev_t *smmu)
{

    /* Invalidate any cached configuration */
    if (smmu_cmdq_issue_cmd(smmu, CMDQ_OP_CFGI_STE))
        return -1;
    if (smmu_cmdq_issue_cmd(smmu, CMDQ_OP_CMD_SYNC))
        return -1;

    return smmu_cmdq_poll_until_consumed(smmu);
}

static int smmu_tlbi_prefetch_cfg(smmu_dev_t *smmu)
{

    /* Invalidate any cached configuration */
    if (smmu_cmdq_issue_cmd(smmu, CMDQ_OP_CFGI_STE))
        return -1;

    return smmu_cmdq_poll_until_consumed(smmu);
}

int smmu_dpti_all(smmu_dev_t *smmu)
{
    if (smmu_cmdq_issue_cmd(smmu, CMDQ_OP_DPTI_ALL))
        return -1;
    if (smmu_cmdq_issue_cmd(smmu, CMDQ_OP_CMD_SYNC))
        return -1;

    return smmu_cmdq_poll_until_consumed(smmu);
}

static int smmu_tlbi_cfgi(smmu_dev_t *smmu)
{

    /* Invalidate any cached configuration */
    if (smmu_cmdq_issue_cmd(smmu, CMDQ_OP_CFGI_ALL))
        return -1;
    if (smmu->supported.hyp && smmu_cmdq_issue_cmd(smmu, CMDQ_OP_TLBI_EL2_ALL))
        return -1;
    if (smmu_cmdq_issue_cmd(smmu, CMDQ_OP_TLBI_NSNH_ALL))
        return -1;
    if (smmu_cmdq_issue_cmd(smmu, CMDQ_OP_CMD_SYNC))
        return -1;

    return smmu_cmdq_poll_until_consumed(smmu);
}

uint32_t val_el3_smmu_gpt_invalidate(smmu_master_attributes_t master_attr)
{
    smmu_dev_t *smmu;
    uint32_t idr0;
    uint32_t ctrl = SMMU_ROOT_TLBI_CTRL_BUSY_MASK;
    uint32_t timeout;
    uint64_t tlbi;

    if (g_smmu == NULL)
        return 1;

    if (master_attr.smmu_index >= g_num_smmus)
        return 1;

    smmu = &g_smmu[master_attr.smmu_index];
    if (smmu->base == 0)
        return 1;

    g_sid = master_attr.streamid;
    val_el3_mem_barrier();
    idr0 = val_el3_mmio_read(smmu->base + SMMU_ROOT_IDRO);
    /* Prefer register-based invalidation when supported: broadcast support
     * alone does not ensure that the platform has enabled DVM delivery to
     * this SMMU.
     */
    if ((idr0 & SMMU_ROOT_IDR0_RGPTM_MASK) == 0u) {
        if ((idr0 & SMMU_ROOT_IDR0_BGPTM_MASK) == 0u)
            return 1;

        /* Broadcast-only SMMUs require platform DVM delivery. The helper
         * includes the completing DSB.
         */
        val_el3_tlbi_paallos();
        return 0;
    }

    timeout = SMMU_REG_POLL_TIMEOUT;
    while (timeout--) {
        ctrl = val_el3_mmio_read(smmu->base + SMMU_ROOT_TLBI_CTRL);
        if ((ctrl & SMMU_ROOT_TLBI_CTRL_BUSY_MASK) == 0u)
            break;
    }
    if ((ctrl & SMMU_ROOT_TLBI_CTRL_BUSY_MASK) != 0u) {
        ERROR("\n      timed out waiting for ROOT_TLBI_CTRL to become idle     ");
        return 1;
    }

    tlbi = 0u;
    tlbi |= 1ULL << 0; /* ALL = 1 */
    val_el3_mmio_write64(smmu->base + SMMU_ROOT_TLBI, tlbi);

    val_el3_mmio_write(smmu->base + SMMU_ROOT_TLBI_CTRL, 1u);

    timeout = SMMU_REG_POLL_TIMEOUT;
    while (timeout--) {
        ctrl = val_el3_mmio_read(smmu->base + SMMU_ROOT_TLBI_CTRL);
        if ((ctrl & SMMU_ROOT_TLBI_CTRL_BUSY_MASK) == 0u)
            break;
    }
    if ((ctrl & SMMU_ROOT_TLBI_CTRL_BUSY_MASK) != 0u) {
        ERROR("\n      timed out waiting for ROOT_TLBI_CTRL completion     ");
        return 1;
    }

    return 0;
}

static void smmu_strtab_write_ste(smmu_master_t *master, uint64_t *ste, smmu_dev_t *smmu)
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
        case SMMU_STAGE_BYPASS:
            val |= BITFIELD_SET(STRTAB_STE_0_CONFIG,
                    STRTAB_STE_0_CONFIG_BYPASS);
            ste[0] = val;
            ste[1] = BITFIELD_SET(STRTAB_STE_1_SHCFG,
                     STRTAB_STE_1_SHCFG_INCOMING);
            ste[2] = 0;
            return;
        default:
            return;
        }
    }
    else
    {
        val &= ~STRTAB_STE_0_V;
        val |= BITFIELD_SET(STRTAB_STE_0_CONFIG,
                    STRTAB_STE_0_CONFIG_ABORT);

        ste[0] = val;
        ste[1] = BITFIELD_SET(STRTAB_STE_1_SHCFG,
                 STRTAB_STE_1_SHCFG_INCOMING);
        ste[2] = 0;
        return;
    }

    if (stage2_cfg) {
        ste[1] |= BITFIELD_SET(STRTAB_STE_1_STRW, 0x2) | BITFIELD_SET(STRTAB_STE_1_EATS, 0x3) |
                  BITFIELD_SET(STRTAB_STE_1_SHCFG, STRTAB_STE_1_SHCFG_INCOMING) |
                  BITFIELD_SET(STRTAB_STE_1_NSCFG, master->rme_nscfg);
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
             BITFIELD_SET(STRTAB_STE_1_EATS, 0x3);

        val |= (stage1_cfg->cdcfg.cdtab_phys &
            (STRTAB_STE_0_S1CONTEXTPTR_MASK << STRTAB_STE_0_S1CONTEXTPTR_SHIFT)) |
            BITFIELD_SET(STRTAB_STE_0_CONFIG, STRTAB_STE_0_CONFIG_S1_TRANS) |
            BITFIELD_SET(STRTAB_STE_0_S1CDMAX, stage1_cfg->s1cdmax) |
            BITFIELD_SET(STRTAB_STE_0_S1FMT, stage1_cfg->s1fmt);
    }

    ste[0] = val;
    smmu_tlbi_cached_ste(smmu);

    /* Issue a PREFETCH command so that new config for SID is fetched by SMMU */
    smmu_tlbi_prefetch_cfg(smmu);

}

static uint32_t smmu_strtab_init_linear(smmu_dev_t *smmu)
{
    uint64_t *ste;
    uint32_t size, i;
    smmu_strtab_config_t *cfg = &smmu->strtab_cfg;

    size = (1 << smmu->strtab_sid_bits) * (STRTAB_STE_DWORDS << 3);
    cfg->strtab_ptr = val_el3_memory_calloc(2, size, SIZE_4KB);
    if (!cfg->strtab_ptr) {
        ERROR("\n      Failed to allocate linear stream table.     ");
        return 0;
    }

    cfg->strtab_phys = align_to_size((uint64_t)val_el3_memory_virt_to_phys(cfg->strtab_ptr), size);
    cfg->strtab64 = (uint64_t *)align_to_size((uint64_t)cfg->strtab_ptr, size);
    cfg->l1_ent_count = 1 << smmu->strtab_sid_bits;
    cfg->strtab_base_cfg = BITFIELD_SET(STRTAB_BASE_CFG_FMT, STRTAB_BASE_CFG_FMT_LINEAR) |
                           BITFIELD_SET(STRTAB_BASE_CFG_LOG2SIZE, smmu->strtab_sid_bits);

    for (ste = cfg->strtab64, i = 0; i < cfg->l1_ent_count; ++i, ste += STRTAB_STE_DWORDS)
        smmu_strtab_write_ste(NULL, ste, smmu);
    return 1;
}

static uint32_t smmu_event_queue_init(smmu_dev_t *smmu)
{
    smmu_queue_type_t *eventq = &smmu->evnt_type;
    uint64_t eventq_size = ((1ULL << eventq->queue.log2nent) * EVTQ_DWORDS_PER_ENT) << 3;

    eventq_size = (eventq_size < 32)?32:eventq_size;
    eventq->base_ptr = val_el3_memory_calloc(2, eventq_size, SIZE_4KB);
    if (!eventq->base_ptr) {
        ERROR("\n      Failed to allocate queue struct.     ");
        return 0;
    }
    eventq->base_phys = (uint64_t)val_el3_memory_virt_to_phys(eventq->base_ptr);
    eventq->base_phys = align_to_size(eventq->base_phys, eventq_size);
    eventq->base = (uint8_t *)align_to_size((uint64_t)eventq->base_ptr, eventq_size);
    eventq->entry_size = EVTQ_DWORDS_PER_ENT << 3;

    eventq->queue_base = QUEUE_BASE_RWA |
                       (eventq->base_phys & (QUEUE_BASE_ADDR_MASK << QUEUE_BASE_ADDR_SHIFT)) |
                       BITFIELD_SET(QUEUE_BASE_LOG2SIZE, eventq->queue.log2nent);

    eventq->queue.prod = eventq->queue.cons = 0;
    return 1;
}

static uint32_t smmu_cmd_queue_init(smmu_dev_t *smmu)
{
    smmu_queue_type_t *cmdq = &smmu->cmd_type;
    uint64_t cmdq_size;

#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)

    /*
     * EL3 ACS also only issues a small number of synchronous CMDQ commands at
     * a time, so there is no value in provisioning the full model-advertised
     * queue depth in CSS simulation.
     */
    if (cmdq->queue.log2nent > 3)
        cmdq->queue.log2nent = 3;
#endif

    cmdq_size = ((1ULL << cmdq->queue.log2nent) * QUEUE_DWORDS_PER_ENT) << 3;
    cmdq_size = (cmdq_size < 32)?32:cmdq_size;
    cmdq->base_ptr = val_el3_memory_calloc(2, cmdq_size, SIZE_4KB);
    if (!cmdq->base_ptr) {
        ERROR("\n      Failed to allocate queue struct.     ");
        return 0;
    }

    cmdq->base_phys = (uint64_t)val_el3_memory_virt_to_phys(cmdq->base_ptr);
    cmdq->base_phys = align_to_size(cmdq->base_phys, cmdq_size);
    cmdq->base = (uint8_t *)align_to_size((uint64_t)cmdq->base_ptr, cmdq_size);
    cmdq->entry_size = QUEUE_DWORDS_PER_ENT << 3;

    cmdq->queue_base = QUEUE_BASE_RWA |
                       (cmdq->base_phys & (QUEUE_BASE_ADDR_MASK << QUEUE_BASE_ADDR_SHIFT)) |
                       BITFIELD_SET(QUEUE_BASE_LOG2SIZE, cmdq->queue.log2nent);

    cmdq->queue.prod = cmdq->queue.cons = 0;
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
                val_el3_memory_free(cfg->l1_desc[i].l2ptr);
        }
        val_el3_memory_free(cfg->l1_desc);
    }
    val_el3_memory_free(cfg->strtab_ptr);
}

/* Stream table manipulation functions */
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
    smmu_strtab_config_t *cfg = &smmu->strtab_cfg;
    smmu_strtab_l1_desc_t *desc = &cfg->l1_desc[sid >> STRTAB_SPLIT];

    if (desc->l2ptr)
        return 1;

    size = (1 << STRTAB_SPLIT) * STRTAB_STE_DWORDS * BYTES_PER_DWORD;
    strtab = &cfg->strtab64[(sid >> STRTAB_SPLIT) * STRTAB_L1_DESC_DWORDS];

    desc->span = STRTAB_SPLIT + 1;
    desc->l2ptr = val_el3_memory_calloc(2, size, SIZE_16KB);
    if (!desc->l2ptr) {
        ERROR("\n       failed to allocate l2 stream table for SID %u   ", sid);
        return 0;
    }

    desc->l2desc_phys = align_to_size((uint64_t)val_el3_memory_virt_to_phys(desc->l2ptr), size);
    desc->l2desc64 = (uint64_t *)align_to_size((uint64_t)desc->l2ptr, size);
    for (ste = desc->l2desc64, i = 0; i < (1 << STRTAB_SPLIT); ++i, ste += STRTAB_STE_DWORDS)
        smmu_strtab_write_ste(NULL, ste, smmu);

    smmu_strtab_write_level1_desc(strtab, desc);
    return 1;
}

static int smmu_strtab_init_level1(smmu_dev_t *smmu)
{
    smmu_strtab_config_t *cfg = &smmu->strtab_cfg;

    cfg->l1_desc = val_el3_memory_calloc(cfg->l1_ent_count, sizeof(*cfg->l1_desc), SIZE_4KB);

    if (!cfg->l1_desc) {
        ERROR("\n      failed to allocate l1 stream table desc     ");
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
    cfg->strtab_ptr = val_el3_memory_calloc(2, l1_tbl_size, SIZE_4KB);

    if (!cfg->strtab_ptr) {
        ERROR("\n      failed to allocate l1 stream table     ");
        return 0;
    }

    cfg->strtab_phys = align_to_size((uint64_t)val_el3_memory_virt_to_phys(cfg->strtab_ptr),
                                     l1_tbl_size);
    cfg->strtab64 = (uint64_t *)align_to_size((uint64_t)cfg->strtab_ptr, l1_tbl_size);
    cfg->strtab_base_cfg = BITFIELD_SET(STRTAB_BASE_CFG_FMT, STRTAB_BASE_CFG_FMT_2LVL) |
                           BITFIELD_SET(STRTAB_BASE_CFG_LOG2SIZE, log2size) |
                           BITFIELD_SET(STRTAB_BASE_CFG_SPLIT, STRTAB_SPLIT);

    ret = smmu_strtab_init_level1(smmu);
    if (!ret) {
        val_el3_memory_free(cfg->strtab_ptr);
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
        ERROR("\n      Stream table init failed     ");
        return ret;
    }

    /* Set the strtab base address */
    data = smmu->strtab_cfg.strtab_phys & (STRTAB_BASE_ADDR_MASK << STRTAB_BASE_ADDR_SHIFT);
    data |= STRTAB_BASE_RA;
    smmu->strtab_cfg.strtab_base = data;

    return 1;
}

int32_t smmu_reg_write_sync(smmu_dev_t *smmu, uint32_t val,
                   uint32_t reg_off, uint32_t ack_off)
{
    uint64_t timeout = SMMU_REG_POLL_TIMEOUT;
    uint32_t reg;

    val_el3_mmio_write(smmu->base + reg_off, val);

    while (timeout--) {
        reg = val_el3_mmio_read(smmu->base + ack_off);
        if (reg == val)
            return 0;
    }

    return 1;
}

static int32_t smmu_dev_disable(smmu_dev_t *smmu)
{
    int32_t ret;

    ret = smmu_reg_write_sync(smmu, 0, SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0),
                              SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0ACK));
    if (ret)
        ERROR("\n    failed to clear cr0     ");

    return ret;
}

/**
 * @brief Initialize the GMECID register of the given SMMU to 0.
 *
 * @param smmu Pointer to the SMMU device structure.
 * @return void
 */
static void smmu_gmecid_init(smmu_dev_t *smmu)
{
    val_el3_mmio_write(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_GMECID), 0x0);
}

static int32_t smmu_reset(smmu_dev_t *smmu)
{
    int32_t ret;
    uint32_t r_cr0, r_cr1, r_cr2;

    r_cr0 = val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0));
    r_cr0 &= ~CR0_SMMUEN;
    ret = smmu_reg_write_sync(smmu, r_cr0, SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0),
                              SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0ACK));
    if (ret) {
        ERROR("\n      failed to clear SMMU_CR0     ");
        return ret;
    }

    r_cr0 = val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0));
    r_cr0 &= ~CR0_CMDQEN;
    ret = smmu_reg_write_sync(smmu, r_cr0, SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0),
                              SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0ACK));
    if (ret) {
        ERROR("\n      failed to clear SMMU_CR0.CMDQEN");
        return ret;
    }

    r_cr0 = val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0));
    r_cr0 &= ~CR0_EVENTQEN;
    ret = smmu_reg_write_sync(smmu, r_cr0, SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0),
                              SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0ACK));
    if (ret) {
        ERROR("\n      failed to clear SMMU_CR0.EVENTQEN");
        return ret;
    }

    r_cr1 = BITFIELD_SET(CR1_TABLE_SH,  SMMU_SH_ISH) | BITFIELD_SET(CR1_QUEUE_SH, SMMU_SH_ISH) |
           BITFIELD_SET(CR1_TABLE_IC, CR1_CACHE_WB) | BITFIELD_SET(CR1_QUEUE_IC, CR1_CACHE_WB) |
           BITFIELD_SET(CR1_TABLE_OC, CR1_CACHE_WB) | BITFIELD_SET(CR1_QUEUE_OC, CR1_CACHE_WB);
    val_el3_mmio_write(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_CR1), r_cr1);

    r_cr2 = val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_CR2));
    r_cr2 |= ENABLE_E2H;
    val_el3_mmio_write(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_CR2), r_cr2); //Enable E2H

    val_el3_mmio_write64(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_STRTAB_BASE),
                         smmu->strtab_cfg.strtab_base);
    val_el3_mmio_write(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_STRTAB_BASE_CFG),
            smmu->strtab_cfg.strtab_base_cfg);

    smmu_configure_queue(smmu, &smmu->cmd_type, SMMU_R_PAGE0_REG(smmu, SMMU_R_CMDQ_BASE),
                         SMMU_R_PAGE0_REG(smmu, SMMU_R_CMDQ_CONS),
                         SMMU_R_PAGE0_REG(smmu, SMMU_R_CMDQ_PROD));
    smmu_configure_queue(smmu, &smmu->evnt_type, SMMU_R_PAGE0_REG(smmu, SMMU_R_EVTQ_BASE),
                         SMMU_R_PAGE1_REG(smmu, SMMU_R_EVTQ_CONS),
                         SMMU_R_PAGE1_REG(smmu, SMMU_R_EVTQ_PROD));

    if (val_el3_smmu_supports_mec(smmu))
        smmu_gmecid_init(smmu);

    r_cr0 = val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0));
    r_cr0 |= CR0_CMDQEN;
    ret = smmu_reg_write_sync(smmu, r_cr0, SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0),
                      SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0ACK));
    if (ret) {
        ERROR("\n      failed to enable command queue     ");
        return ret;
    }

    r_cr0 |= CR0_EVENTQEN;
    ret = smmu_reg_write_sync(smmu, r_cr0, SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0),
                      SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0ACK));
    if (ret) {
        ERROR("\n      failed to enable command queue     ");
        return ret;
    }

    if (smmu_tlbi_cfgi(smmu))
        return 0;

    r_cr0 |= CR0_SMMUEN;
    ret = smmu_reg_write_sync(smmu, r_cr0, SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0),
                      SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0ACK));
    if (ret) {
        ERROR("\n      failed to enable SMMU     ");
        return ret;
    }
    return 1;
}

uint32_t smmu_set_state(uint32_t smmu_index, uint32_t en)
{
    smmu_dev_t *smmu;
    uint32_t cr0_val;
    int ret;

    if (smmu_index >= g_num_smmus)
    {
        ERROR("\n      smmu_set_state: invalid smmu index    ");
        return 1;
    }

    smmu = &g_smmu[smmu_index];
    if (smmu->base == 0)
    {
        ERROR("\n      smmu_set_state: smmu unsupported     ");
        return 1;
    }

    cr0_val = val_el3_mmio_read(smmu->base + SMMU_CR0_OFFSET);

    if (en)
        cr0_val |= (uint32_t)CR0_SMMUEN;
    else
        cr0_val &= ~((uint32_t)CR0_SMMUEN);

    ret = smmu_reg_write_sync(smmu, cr0_val, SMMU_CR0_OFFSET,
                      SMMU_CR0ACK_OFFSET);
    if (ret)
    {
        ERROR("\n      smmu_set_state: failed to set SMMU state     ");
        return ret;
    }
    return 0;
}

/**
  @brief Disable SMMU translations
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
    uint32_t idr0, idr1, idr5;

    idr0 = val_el3_mmio_read(smmu->base + SMMU_IDR0_OFFSET);

    if (BITFIELD_GET(IDR0_ST_LEVEL, idr0) == IDR0_ST_LEVEL_2LVL)
        smmu->supported.st_level_2lvl = 1;

    if (idr0 & IDR0_CD2L)
        smmu->supported.cd2l = 1;

    if (idr0 & IDR0_HYP)
        smmu->supported.hyp = 1;

    if (idr0 & IDR0_S1P)
        smmu->supported.s1p = 1;

    if (idr0 & IDR0_S2P)
        smmu->supported.s2p = 1;

    if (!(idr0 & (IDR0_S1P | IDR0_S2P))) {
        ERROR("\n      no translation support!     ");
        return 0;
    }

    switch (BITFIELD_GET(IDR0_TTF, idr0)) {
    case IDR0_TTF_AARCH32_64:
        smmu->ias = 40;
        break;
    case IDR0_TTF_AARCH64:
        break;
    default:
        ERROR("\n      AArch64 table format not supported!     ");
        return 0;
    }

    idr1 = val_el3_mmio_read(smmu->base + SMMU_IDR1_OFFSET);
    if (idr1 & (IDR1_TABLES_PRESET | IDR1_QUEUES_PRESET)) {
        ERROR("\n      fixed table base address not supported     ");
        return 0;
    }

    smmu->cmd_type.queue.log2nent = BITFIELD_GET(IDR1_CMDQS, idr1);
    if (smmu->cmd_type.queue.log2nent > MAX_LOG2_CMD_QUEUE_SIZE)
        smmu->cmd_type.queue.log2nent = MAX_LOG2_CMD_QUEUE_SIZE;

    smmu->evnt_type.queue.log2nent = BITFIELD_GET(IDR1_EVTQS, idr1);
    if (smmu->evnt_type.queue.log2nent > MAX_LOG2_EVT_QUEUE_SIZE)
        smmu->evnt_type.queue.log2nent = MAX_LOG2_EVT_QUEUE_SIZE;

    /* SID/SSID sizes */
    smmu->sid_bits = BITFIELD_GET(IDR1_SIDSIZE, idr1);
    smmu->strtab_sid_bits = PLATFORM_OVERRIDE_SMMU_STRTAB_BITS;
    if (smmu->strtab_sid_bits > smmu->sid_bits)
        smmu->strtab_sid_bits = smmu->sid_bits;

    smmu->ssid_bits = BITFIELD_GET(IDR1_SSIDSIZE, idr1);

#if defined(TARGET_SIMULATION) && defined(TARGET_BM_BOOT)

    /*
     * Limit simulation allocations to the platform's configured span.
     * The span above is already bounded by the hardware IDR1.SIDSIZE.
     */
    if (smmu->sid_bits > smmu->strtab_sid_bits)
        smmu->sid_bits = smmu->strtab_sid_bits;
#endif

    INFO("ssid_bits = %d", smmu->ssid_bits);
    INFO("sid_bits = %d\n", smmu->sid_bits);
    INFO("strtab_sid_bits = %d\n", smmu->strtab_sid_bits);

    if (smmu->strtab_sid_bits <= STRTAB_SPLIT)
        smmu->supported.st_level_2lvl = 0;

    /* IDR5 */
    idr5 = val_el3_mmio_read(smmu->base + SMMU_IDR5_OFFSET);

    if (BITFIELD_GET(IDR5_OAS, idr5) >= SMMU_OAS_MAX_IDX) {
        ERROR("\n      Unknown output address size     ");
        return 0;
    }
    smmu->oas = smmu_oas[BITFIELD_GET(IDR5_OAS, idr5)];
    smmu->ias = get_max(smmu->ias, smmu->oas);

    INFO("ias %ld-bit ", smmu->ias);
    INFO("oas %ld-bit\n", smmu->oas);

    return 1;
}

static uint64_t *smmu_strtab_get_ste_for_sid(smmu_dev_t *smmu, uint32_t sid)
{
    smmu_strtab_config_t *cfg = &smmu->strtab_cfg;
    smmu_strtab_l1_desc_t *l1_desc;
    if (!smmu->supported.st_level_2lvl)
        return &cfg->strtab64[sid * STRTAB_STE_DWORDS];

    l1_desc = &cfg->l1_desc[((sid >> STRTAB_SPLIT) * STRTAB_L1_DESC_DWORDS)];
    if (l1_desc->l2desc64 == NULL)
        return NULL;
    return &l1_desc->l2desc64[((sid & ((1 << STRTAB_SPLIT) - 1)) * STRTAB_STE_DWORDS)];
}

static void dump_strtab(uint64_t *ste)
{
    int i;

    for (i = 0; i < 8; i++) {
        INFO("ste[%d] = ", i);
        INFO("%p\n", (void *)ste[i]);
    }
}

static void dump_cdtab(uint64_t *ctx_desc)
{
    int i;

    for (i = 0; i < 8; i++) {
        INFO("ctx_desc[%d] = ", i);
        INFO("%lx\n", ctx_desc[i]);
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

    l1_desc->l2ptr = val_el3_memory_alloc(size*2, BYTES_PER_DWORD);
    if (!l1_desc->l2ptr) {
        ERROR("\n      failed to allocate context descriptor table     ");
        return 1;
    }
    l1_desc->l2desc_phys = align_to_size((uint64_t)val_el3_memory_virt_to_phys(l1_desc->l2ptr),
                                         size);
    l1_desc->l2desc64 = (uint64_t *)align_to_size((uint64_t)l1_desc->l2ptr, size);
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
        ERROR("\n      smmu_cdtab_write_ctx_desc: ssid out of range     ");
        return 0;
    }

    cdptr = smmu_cdtab_get_ctx_desc(master);
    if (!cdptr)
    {
        ERROR("\n      smmu_cdtab_write_ctx_desc: cdptr is NULL     ");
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
    uint64_t max_contexts;
    uint32_t i;
    uint32_t num_l1_ents;
    smmu_stage1_config_t *cfg = &master->stage1_config;
    smmu_cdtab_config_t *cdcfg = &cfg->cdcfg;

    max_contexts = 1 << cfg->s1cdmax;

    if (master->smmu->supported.cd2l &&
        max_contexts > CDTAB_L2_ENTRY_COUNT)
    {
        num_l1_ents = (max_contexts + CDTAB_L2_ENTRY_COUNT - 1)/CDTAB_L2_ENTRY_COUNT;
        for (i = 0; i < num_l1_ents; i++)
        {
            if (cdcfg->l1_desc[i].l2ptr != NULL)
                val_el3_memory_free(cdcfg->l1_desc[i].l2ptr);

        }
        val_el3_memory_free(cdcfg->l1_desc);
    }
    val_el3_memory_free(cdcfg->cdtab_ptr);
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

        cdcfg->l1_desc =
               val_el3_memory_calloc(cdcfg->l1_ent_count, sizeof(*cdcfg->l1_desc), BYTES_PER_DWORD);

        if (!cdcfg->l1_desc)
            return 0;

        l1_tbl_size = cdcfg->l1_ent_count * (CDTAB_L1_DESC_DWORDS << 3);
    } else {
        cfg->s1fmt = STRTAB_STE_0_S1FMT_LINEAR;
        cdcfg->l1_ent_count = cdmax;
        l1_tbl_size = cdmax * (CDTAB_CD_DWORDS << 3);
    }

    cdcfg->cdtab_ptr = val_el3_memory_calloc(2, l1_tbl_size, BYTES_PER_DWORD);
    if (!cdcfg->cdtab_ptr) {
        ERROR("\n      smmu_cdtab_alloc: alloc failed     ");
        return 0;
    }

    cdcfg->cdtab_phys =
                align_to_size((uint64_t)val_el3_memory_virt_to_phys(cdcfg->cdtab_ptr), l1_tbl_size);
    cdcfg->cdtab64 = (uint64_t *)align_to_size((uint64_t)cdcfg->cdtab_ptr, l1_tbl_size);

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
    node = val_el3_memory_alloc(sizeof(struct smmu_master_node), BYTES_PER_DWORD);
    if (node == NULL)
        return NULL;

    node->master = val_el3_memory_calloc(1, sizeof(smmu_master_t), BYTES_PER_DWORD);
    if (node->master == NULL)
    {
        val_el3_memory_free(node);
        return NULL;
    }

    node->next = g_smmu_master_list_head;
    g_smmu_master_list_head = node;

    return node->master;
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
/**
 * @brief Map a master's stream to a realm page table using SMMU configuration.
 *
 * @param master_attr  Master attributes (SMMU index, SID/SSID, stage settings).
 * @param pgt_desc     Page table descriptor used for mapping.
 * @return 0 on success, 1 on error.
 */
uint32_t val_el3_smmu_rlm_map(smmu_master_attributes_t master_attr, pgt_descriptor_t pgt_desc)
{
    smmu_master_t *master;
    smmu_dev_t *smmu;
    uint64_t *ste;

    g_sid = master_attr.streamid;
    if (g_smmu == NULL)
        return 1;

    if (master_attr.smmu_index >= g_num_smmus)
    {
        ERROR("\n      val_smmu_map: invalid smmu index     ");
        return 1;
    }

    smmu = &g_smmu[master_attr.smmu_index];
    if (smmu->base == 0)
    {
        ERROR("\n      val_smmu_map: smmu unsupported     ");
        return 1;
    }

    master = smmu_master_at(smmu, master_attr.streamid, 1u);
    if (master == NULL)
        return 1;

    if (master->smmu == NULL)
    {
        master->smmu = smmu;
        master->sid = master_attr.streamid;
        master->ssid_bits = master_attr.ssid_bits;
    }
    master->rme_nscfg = master_attr.rme_nscfg;

    /* Support for stage 1 and stage 2 translations in one stream table entry(STE)
     * This implementation only supports either stage 1 or stage 2 in one STE
     */
    if (master_attr.stage2)
    {
        if (!smmu->supported.s2p)
            return 1;
        master->stage = SMMU_STAGE_S2;
    }
    else if (master_attr.bypass)
    {
        master->stage = SMMU_STAGE_BYPASS;
    } else
    {
        if (!smmu->supported.s1p)
            return 1;
        master->stage = SMMU_STAGE_S1;
        master->ssid = master_attr.substreamid;
    }

    if (master_attr.streamid >= (0x1ul << smmu->sid_bits))
    {
        ERROR("\n    val_smmu_map: sid %d unsupported by SMMU       ", master_attr.streamid);
        return 1;
    }

    if (master_attr.streamid >= (0x1ul << smmu->strtab_sid_bits))
    {
        ERROR("\n    val_smmu_map: sid %d outside configured stream table       ",
              master_attr.streamid);
        return 1;
    }

    if (smmu->supported.st_level_2lvl) {
        if (!smmu_strtab_init_level2(smmu, g_sid))
        {
            ERROR("\n      val_smmu_map: l2 stream table init failed     ");
            return 1;
        }
    }

    if (master->stage == SMMU_STAGE_S2)
    {
        smmu_stage2_config_t *cfg = &master->stage2_config;

        cfg->vmid = 0;
        cfg->vttbr = pgt_desc.pgt_base;
        cfg->vtcr = BITFIELD_SET(STRTAB_STE_2_VTCR_S2T0SZ, pgt_desc.vtcr.tsz) |
                    BITFIELD_SET(STRTAB_STE_2_VTCR_S2SL0, pgt_desc.vtcr.sl) |
                    BITFIELD_SET(STRTAB_STE_2_VTCR_S2IR0, pgt_desc.vtcr.irgn) |
                    BITFIELD_SET(STRTAB_STE_2_VTCR_S2OR0, pgt_desc.vtcr.orgn) |
                    BITFIELD_SET(STRTAB_STE_2_VTCR_S2SH0, pgt_desc.vtcr.sh) |
                    BITFIELD_SET(STRTAB_STE_2_VTCR_S2TG, pgt_desc.vtcr.tg) |
                    BITFIELD_SET(STRTAB_STE_2_VTCR_S2PS, pgt_desc.vtcr.ps);
    }

    if (master->stage == SMMU_STAGE_S1)
    {
        smmu_stage1_config_t *cfg = &master->stage1_config;

        cfg->s1cdmax = master->ssid_bits;
        if (cfg->cdcfg.cdtab_ptr == NULL) {
            if (!smmu_cdtab_alloc(master))
                return 1;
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
            return 1;
    }

    ste = smmu_strtab_get_ste_for_sid(smmu, master->sid);
    smmu_strtab_write_ste(master, ste, smmu);
    dump_strtab(ste);

    /* Disable the GPC before the Invalidation to avoid GPF
     * Note: Remove once making all the allocated memory GPI_ANY
     */
    uint32_t root_cr0;
    uint32_t root_cr0_orig;
    root_cr0_orig = val_el3_mmio_read(smmu->base + SMMU_ROOT_CR0);
    root_cr0 = root_cr0_orig & ~0x2ul;
    smmu_reg_write_sync(smmu, root_cr0, SMMU_ROOT_CR0, SMMU_ROOT_CR0_ACK);

    smmu_tlbi_cfgi(smmu);

    /* Restore GPC enable after invalidation. */
    smmu_reg_write_sync(smmu, root_cr0_orig, SMMU_ROOT_CR0, SMMU_ROOT_CR0_ACK);

    return 0;
}

/**
 * @brief Detach a quiesced Realm stream and release its context tables.
 *
 * @param master_attr  Master attributes (SMMU index, SID/SSID, stage settings).
 * @return 0 on success (including an already detached stream), 1 on error.
 *         The caller may free translation tables only after success.
 */
static uint32_t smmu_unmap(smmu_master_attributes_t master_attr)
{
    smmu_master_t *master;
    smmu_dev_t *smmu;
    uint64_t *strtab;
    uint32_t root_cr0;
    uint32_t status;

    if (g_smmu == NULL || master_attr.smmu_index >= g_num_smmus)
        return 1;
    smmu = &g_smmu[master_attr.smmu_index];
    if (smmu->base == 0)
    {
        ERROR("\n      val_smmu_map: smmu unsupported     ");
        return 1;
    }

    if (master_attr.streamid >= (0x1ull << smmu->sid_bits))
        return 1;

    if (master_attr.streamid >= (0x1ull << smmu->strtab_sid_bits))
        return 1;

    master = smmu_master_at(smmu, master_attr.streamid, 0u);
    if (master == NULL)
        return 0;

    g_sid = master_attr.streamid;
    strtab = smmu_strtab_get_ste_for_sid(master->smmu, master_attr.streamid);
    if (strtab != NULL)
        smmu_strtab_write_ste(NULL, strtab, smmu);
    val_el3_mem_barrier();

    root_cr0 = val_el3_mmio_read(smmu->base + SMMU_ROOT_CR0);
    status = smmu_reg_write_sync(smmu, root_cr0 & ~0x2ul,
                                 SMMU_ROOT_CR0, SMMU_ROOT_CR0_ACK);
    if (status == 0)
        status = smmu_tlbi_cfgi(smmu);
    if (smmu_reg_write_sync(smmu, root_cr0, SMMU_ROOT_CR0, SMMU_ROOT_CR0_ACK))
        status = 1;
    if (status == 0) {
        smmu_cdtab_free(master);
        val_el3_memory_set(master, sizeof(smmu_master_t), 0);
    }
    return status;
}

uint32_t val_el3_smmu_unmap(smmu_master_attributes_t master_attr)
{
    uint32_t status;
    uint32_t saved_mecid = 0;
    const uint32_t mec_enabled = val_el3_is_mec_enabled();

    /* SMMU software state, stream/context tables and queues use VAL_GMECID.
     * The caller may have selected another MECID for its translation tables
     * (RDRVTK uses 1). Detach in the SMMU context, then restore the caller's
     * context on every return so it can safely destroy those tables.
     */
    if (mec_enabled) {
        saved_mecid = (uint32_t)val_el3_read_mecid_rl_a_el3();
        val_el3_write_mecid(VAL_GMECID);
    }

    status = smmu_unmap(master_attr);

    if (mec_enabled)
        val_el3_write_mecid(saved_mecid);

    return status;
}

uint32_t val_el3_smmu_init_one(smmu_dev_t *smmu)
{
    uint32_t root_idr0;
    uint32_t ba_realm;

    if (smmu->base == 0)
        return 1;

    root_idr0 = val_el3_mmio_read(smmu->base + SMMU_ROOT_IDR0);
    ba_realm = VAL_EXTRACT_BITS(root_idr0, SMMU_ROOT_IDR0_BA_REALM_SHIFT,
                                SMMU_ROOT_IDR0_BA_REALM_SHIFT + 9);
    smmu->r_page0_offset = SMMU_REALM_PAGE0_OFFSET(ba_realm);
    smmu->r_page1_offset = SMMU_REALM_PAGE1_OFFSET(ba_realm);

    INFO("SMMU ROOT_IDR0=0x%x BA_REALM=%u R_PAGE0=0x%x R_PAGE1=0x%x\n",
         root_idr0, ba_realm, smmu->r_page0_offset, smmu->r_page1_offset);

    if (!smmu_probe(smmu))
        return 1;

    if (!smmu_cmd_queue_init(smmu))
        return 1;

    if (!smmu_event_queue_init(smmu))
        return 1;

    if (!smmu_strtab_init(smmu))
        return 1;

    if (!smmu_reset(smmu))
        return 1;

    return 0;
}

/**
  @brief  Disable all SMMUs and free all associated memory
  @return void
**/
void val_el3_smmu_stop(void)
{
    int i;
    smmu_dev_t *smmu;

    for (i = 0; i < g_num_smmus; i++)
    {
        smmu = &g_smmu[i];
        if (smmu->base == 0)
            continue;
        smmu_dev_disable(smmu);
        if (smmu->cmd_type.base_ptr)
            val_el3_memory_free(smmu->cmd_type.base_ptr);
        smmu_free_strtab(smmu);
    }
    val_el3_memory_free(g_smmu);
}

uint32_t
val_el3_smmu_program_dpt_base(smmu_dev_t *smmu, uint64_t dpt_base)
{
  uint32_t lower;
  uint32_t upper;
  uint32_t ret;

  lower = (uint32_t)((dpt_base) & SMMU_R_DPT_BASE_LOW_MASK);
  upper = (uint32_t)((dpt_base >> SMMU_R_DPT_BASE_HIGH_SHIFT) & SMMU_R_DPT_BASE_HIGH_MASK);

  ret = smmu_reg_write_sync(smmu, lower << SMMU_R_DPT_BASE_LOW_SHIFT,
                                SMMU_R_PAGE0_REG(smmu, SMMU_R_DPT_BASE_LOW),
                                SMMU_R_PAGE0_REG(smmu, SMMU_R_DPT_BASE_LOW));
  if (ret)
  {
      ERROR(" SMMU Base: %lx Write error for DPT Base Low", smmu->base);
      return ret;
  }

  ret = smmu_reg_write_sync(smmu, upper, SMMU_R_PAGE0_REG(smmu, SMMU_R_DPT_BASE_HIGH),
                            SMMU_R_PAGE0_REG(smmu, SMMU_R_DPT_BASE_HIGH));
  if (ret)
  {
      ERROR("\n SMMU Base: %lx Write error for DPT Base High", smmu->base);
      return ret;
  }

  ret = smmu_dpti_all(smmu);
  if (ret)
  {
      ERROR("\n SMMU Base: %lx DPT invalidate failed", smmu->base);
      return ret;
  }

  return 0;
}

uint32_t val_el3_enable_dpt_walk(smmu_dev_t *smmu)
{
  uint32_t cr0;
  uint32_t ret;

  cr0 = val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0));
  cr0 |= 1 << SMMU_R_DPT_WALK_EN_SHIFT;
  cr0 |= 1 << SMMU_R_ATSCHK_EN_SHIFT;
  cr0 |= CR0_SMMUEN;

  ret = smmu_reg_write_sync(smmu, cr0, SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0),
                            SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0ACK));
  if (ret)
  {
      ERROR("cr0 not updated for SMMU base: 0x%lx", smmu->base);
      return ret;
  }

  return 0;
}

uint32_t val_el3_disable_dpt_walk(smmu_dev_t *smmu)
{
  uint32_t cr0;
  uint32_t ret;

  cr0 = val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0));
  cr0 &= ~(1 << SMMU_R_DPT_WALK_EN_SHIFT);

  ret = smmu_reg_write_sync(smmu, cr0, SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0),
                            SMMU_R_PAGE0_REG(smmu, SMMU_R_CR0ACK));
  if (ret)
  {
      ERROR("cr0 not updated for SMMU base: 0x%lx", smmu->base);
      return ret;
  }

  return 0;
}

uint32_t
val_el3_dpt_get_cfg_values(uint64_t *oas, uint64_t *dptps, uint64_t *l0dptsz,
		       uint64_t *dptgs, smmu_dev_t *smmu)
{

  *oas = VAL_EXTRACT_BITS(val_el3_mmio_read(smmu->base + SMMU_IDR5_OFFSET), 0, 2);

  if (*oas < SMMU_OAS_MAX_IDX)
      *oas = smmu_oas[*oas];
  else
      *oas = 0;

  *dptps = VAL_EXTRACT_BITS(
           val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_DPT_BASE_CFG)), 0, 2);
  if (*dptps < DPT_PS_MAX_IDX)
      *dptps = dpt_dptps[*dptps];
  else
      *dptps = 0;

  *l0dptsz = VAL_EXTRACT_BITS(
             val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_DPT_BASE_CFG)),
             20, 23);
  if (*l0dptsz < DPT_L0SZ_MAX_IDX)
      *l0dptsz = dpt_l0dptsz[*l0dptsz];
  else
      *l0dptsz = 0;

  *dptgs = VAL_EXTRACT_BITS(
           val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_DPT_BASE_CFG)), 14, 15);

  if (*dptgs < DPT_PS_MAX_IDX)
      *dptgs = dpt_dptgs[*dptgs];
  else
      *dptgs = 0;

  return 0;
}

uint32_t
val_el3_dpt_decode_dpt_cfg(uint32_t *dptps_decode, uint32_t *l0dptsz_decode,
                       uint32_t *dptgs_decode, smmu_dev_t *smmu)
{
  *dptps_decode = dptps_value[VAL_EXTRACT_BITS(
                  val_el3_mmio_read(smmu->base +
                                     SMMU_R_PAGE0_REG(smmu, SMMU_R_DPT_BASE_CFG)), 0, 2)];
  *l0dptsz_decode = l0dptsz_value[VAL_EXTRACT_BITS(
                    val_el3_mmio_read(smmu->base +
                                       SMMU_R_PAGE0_REG(smmu, SMMU_R_DPT_BASE_CFG)), 20, 23)];
  *dptgs_decode = dptgs_value[VAL_EXTRACT_BITS(
                  val_el3_mmio_read(smmu->base +
                                     SMMU_R_PAGE0_REG(smmu, SMMU_R_DPT_BASE_CFG)), 14, 15)];

  return 0;
}

uint64_t
val_el3_smmu_get_dpt_base(smmu_dev_t *smmu)
{
  uint32_t lower;
  uint32_t upper;
  uint64_t dpt_base = 0;

  lower = val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_DPT_BASE_LOW));
  upper = val_el3_mmio_read(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_DPT_BASE_HIGH));
  dpt_base = (((uint32_t)(lower >> 12) & 0xFFFFF) | ((uint64_t)(upper & 0xFFFFF) << 20));
  return dpt_base << 12;
}

uint32_t
val_el3_dpt_invalidate_all(uint64_t smmu_index)
{
  smmu_dev_t *smmu;

  if ((g_smmu == NULL) || (smmu_index >= g_num_smmus))
      return 1;

  smmu = &g_smmu[smmu_index];
  if ((smmu->base == 0) || !smmu->supported.dpt) {
      WARN("\n SMMU Base: %lx DPT invalidate skipped, DPT unsupported", smmu->base);
      return 1;
  }

  return smmu_dpti_all(smmu) ? 1 : 0;
}

uint32_t
val_el3_dpt_add_entry(uint64_t translated_addr, uint64_t smmu_info)
{
  uint32_t access;
  uint32_t smmu_index;
  uint32_t l0_index;
  uint64_t oas, dptgs, l0dptsz, dptps;
  uint64_t l0_entry, l1_entry, l1_base;
  uint32_t num_entry, offset, lower, upper, l1_index;
  uint32_t dptps_decode, l0dptsz_decode, dptgs_decode;
  uint64_t entry;
  uint32_t desc;
  smmu_dev_t *smmu;

  access = VAL_EXTRACT_BITS(smmu_info, 0, 31);
  smmu_index = VAL_EXTRACT_BITS(smmu_info, 32, 63);

  if ((g_smmu == NULL) || (smmu_index >= g_num_smmus))
      return 1;

  smmu = &g_smmu[smmu_index];
  if ((smmu->base == 0) || !smmu->supported.dpt) {
      WARN("\n SMMU Base: %lx DPT add skipped, DPT unsupported", smmu->base);
      return 1;
  }

  val_el3_dpt_get_cfg_values(&oas, &dptps, &l0dptsz, &dptgs, smmu);

  INFO("OAS: %lx\n", oas);
  INFO("dptps: %lx\n", dptps);
  INFO("l0dptsz: %lx\n", l0dptsz);
  INFO("dptgs: %lx\n", dptgs);

  if (!dptps || (translated_addr >> dptps))
  {
      ERROR("\n DPT address exceeds configured coverage");
      return 1;
  }

  l0_index = VAL_EXTRACT_BITS(translated_addr, l0dptsz, (dptps - 1));
  offset = l0_index * 8;
  val_el3_dpt_decode_dpt_cfg(&dptps_decode, &l0dptsz_decode, &dptgs_decode, smmu);
  num_entry = 1U << (dptps - l0dptsz);

  if (l0_index >= num_entry)
  {
      ERROR("\n     L0 Index is greater than num of entries");
      return 1;
  }

  entry = val_el3_smmu_get_dpt_base(smmu);
  if (entry == 0) {
      ERROR("\n SMMU Base: %lx DPT base is not programmed", smmu->base);
      return 1;
  }
  entry += offset;
  l0_entry = val_el3_mmio_read64(entry);

  val_el3_mmio_write64(entry, access);

  desc = VAL_EXTRACT_BITS(l0_entry, 0, 1);
  if (desc == 0 || desc == 1)
      return 0;

  lower = VAL_EXTRACT_BITS(l0_entry, 12, 31);
  upper = VAL_EXTRACT_BITS(l0_entry, 32, 51);
  l1_base = ((uint32_t)(lower)) | ((uint32_t)(upper << 20));

  l1_index = VAL_EXTRACT_BITS(translated_addr, (dptgs + 1), (l0dptsz - 1));
  offset = l1_index * 8;
  num_entry = (l0dptsz / dptgs) / 2;

  if (l1_index > num_entry)
  {
      ERROR("\n     L1 Index is greater than num of entries");
      return 1;
  }

  entry = (l1_base + offset);
  l1_entry = val_el3_mmio_read64(entry);

  val_el3_mmio_write64(l1_entry, access);

  return 0;
}

/**
 * @brief Initialize realm DPT tables for a given SMMU device.
 *
 * @param smmu  SMMU device to initialize.
 * @return 0 on success, non-zero on error.
 */
uint32_t
val_el3_smmu_dpt_init(smmu_dev_t *smmu)
{
  uint64_t dpt_base, table_size;
  uint32_t ret, dptps, l0dptsz, l0_encoding;

  dptps = BITFIELD_GET(IDR5_OAS,
                       val_el3_mmio_read(smmu->base + SMMU_IDR5_OFFSET));
  if (dptps >= SMMU_OAS_MAX_IDX)
      return 1;

  /* Keep the L0 table within 4KB where possible; 52-bit coverage needs 64KB. */
  if (smmu_oas[dptps] <= 39)
      l0_encoding = 0;  /* 1GB blocks */
  else if (smmu_oas[dptps] <= 43)
      l0_encoding = 4;  /* 16GB blocks */
  else if (smmu_oas[dptps] <= 45)
      l0_encoding = 6;  /* 64GB blocks */
  else
      l0_encoding = 9;  /* 512GB blocks */

  l0dptsz = dpt_l0dptsz[l0_encoding];
  table_size = (1ULL << (smmu_oas[dptps] - l0dptsz)) * sizeof(uint64_t);
  if (table_size < SIZE_4KB)
      table_size = SIZE_4KB;
  dpt_base = (uint64_t)val_el3_memory_calloc(1, table_size, table_size);
  if (!dpt_base)
      return 1;
  ret = val_el3_disable_dpt_walk(smmu);
  if (ret)
    return ret;

  val_el3_mmio_write(smmu->base + SMMU_R_PAGE0_REG(smmu, SMMU_R_DPT_BASE_CFG),
                     dptps | (l0_encoding << 20));
  ret = val_el3_smmu_program_dpt_base(smmu, dpt_base >> 12);
  if (ret)
    return ret;

  ret = val_el3_enable_dpt_walk(smmu);
  if (ret)
    return ret;

  return 0;
}

/**
  @brief  Scan all available SMMUs in the system and initialize all v3.x SMMUs
  @return None
**/
/**
 * @brief Scan and initialize all available SMMUs for realm usage.
 *
 * @param num_smmu        Number of SMMUs.
 * @param smmu_base_arr   Array of SMMU base addresses.
 */
void val_el3_smmu_init(uint32_t num_smmu, uint64_t *smmu_base_arr)
{
    int i;

    /* If MEC is enabled, use the VAL_GMECID for SMMU initialzation */
    if (val_el3_is_mec_enabled())
        val_el3_write_mecid(VAL_GMECID);

    g_num_smmus = num_smmu;
    if (g_num_smmus == 0)
        return;

    g_smmu = val_el3_memory_calloc(g_num_smmus, sizeof(smmu_dev_t), BYTES_PER_DWORD);
    if (!g_smmu)
    {
        shared_data->status_code = 1;
        const char *msg = "EL3: SMMU_INIT: Memory allocation failed";
        ERROR("\n  %s", msg);
        int j = 0; while (msg[j] && j < sizeof(shared_data->error_msg) - 1) {
            shared_data->error_msg[j] = msg[j]; j++;
        }
        shared_data->error_msg[j] = '\0';
        return;
    }

    for (i = 0; i < g_num_smmus; ++i) {
        if (EXTRACT(ARCH_REV, val_el3_mmio_read(smmu_base_arr[i] + SMMU_AIDR_OFFSET)) < 3)
        {
            ERROR("\n val_smmu_init: SMMUv3.x supported, \
                                skipping smmu %d", i);
            continue;
        }
        g_smmu[i].base = smmu_base_arr[i];
        if (val_el3_smmu_init_one(&g_smmu[i]))
        {
            shared_data->status_code = 1;
            shared_data->error_code = i;
            const char *msg = "EL3: SMMU_INIT:  initialisation failed for smmu :";
            ERROR("\n  %s", msg);
            ERROR(" %lx", shared_data->error_code);
            int j = 0; while (msg[j] && j < sizeof(shared_data->error_msg) - 1) {
                shared_data->error_msg[j] = msg[j]; j++;
            }
            shared_data->error_msg[j] = '\0';
            g_smmu[i].base = 0;
            return;
        }

        /* Warn and skip DPT init if this SMMU does not support DPT. */
        uint64_t r_idr3 = val_el3_mmio_read64(g_smmu[i].base +
                                               SMMU_R_PAGE0_REG(&g_smmu[i], SMMU_R_IDR3));
        if (!VAL_EXTRACT_BITS(r_idr3, DPT_SHIFT, DPT_SHIFT))
        {
            WARN("\n SMMU Base: %lx DPT not supported, SMMU_R_IDR3 = 0x%lx",
                 g_smmu[i].base, r_idr3);
            continue;
        }
        g_smmu[i].supported.dpt = 1;

        if (val_el3_smmu_dpt_init(&g_smmu[i]))
        {
            shared_data->status_code = 1;
            shared_data->error_code = i;
            const char *msg = "EL3: SMMU_INIT:  DPT initialisation failed for smmu :";
            ERROR("\n %s", msg);
            ERROR(" %lx", shared_data->error_code);
            int j = 0; while (msg[j] && j < sizeof(shared_data->error_msg) - 1) {
                shared_data->error_msg[j] = msg[j]; j++;
            }
            shared_data->error_msg[j] = '\0';
            g_smmu[i].base = 0;
            return;
        }
    }

    return;
}

/**
 * @brief Get MECID width supported by SMMU.
 *
 * @param smmu  SMMU device.
 * @return MECID width in bits.
 */
uint32_t val_el3_smmu_get_mecidw(smmu_dev_t *smmu)
{
  return VAL_EXTRACT_BITS(val_el3_mmio_read64(smmu->base +
                         SMMU_R_PAGE0_REG(smmu, SMMU_R_MECIDR)), 0, 3);
}

/**
 * @brief Check if the SMMU supports MEC.
 *
 * @param smmu SMMU device.
 * @return true if MEC is supported, false otherwise.
 */
bool val_el3_smmu_supports_mec(smmu_dev_t *smmu)
{
  return VAL_EXTRACT_BITS(val_el3_mmio_read64(smmu->base +
                         SMMU_R_PAGE0_REG(smmu, SMMU_R_IDR3)), 16, 16);
}

/**
 * @brief Program the MECID value into the STE (Stream Table Entry) for a given SMMU stream ID.
 *
 * @param master_attr Attributes of the SMMU master including stream ID and SMMU index.
 * @param mecid       MECID value to be programmed into the STE.
 * @return 0 on success, 1 on failure.
 */
uint32_t val_el3_smmu_set_rlm_ste_mecid(smmu_master_attributes_t master_attr, uint32_t mecid)
{
  smmu_master_t *master;
  smmu_dev_t *smmu;
  uint64_t *ste;

  g_sid = master_attr.streamid;
  if (g_smmu == NULL)
      return 1;

  if (master_attr.smmu_index >= g_num_smmus)
  {
      ERROR("\n      val_smmu_map: invalid smmu index     ");
      return 1;
  }

  smmu = &g_smmu[master_attr.smmu_index];
  if (smmu->base == 0)
  {
      ERROR("\n      val_smmu_map: smmu unsupported     ");
      return 1;
  }

  master = smmu_master_at(smmu, master_attr.streamid, 1u);
  if (master == NULL)
      return 1;

  if (master->smmu == NULL)
  {
      master->smmu = smmu;
      master->sid = master_attr.streamid;
      master->ssid_bits = master_attr.ssid_bits;
  }


  if (master_attr.streamid >= (0x1ul << smmu->sid_bits))
  {
      ERROR("\n    val_smmu_map: sid %d unsupported by SMMU       ", master_attr.streamid);
      return 1;
  }

  if (master_attr.streamid >= (0x1ul << smmu->strtab_sid_bits))
  {
      ERROR("\n    val_smmu_map: sid %d outside configured stream table       ",
            master_attr.streamid);
      return 1;
  }

  if (smmu->supported.st_level_2lvl) {
      if (!smmu_strtab_init_level2(smmu, g_sid))
      {
          ERROR("\n      val_smmu_map: l2 stream table init failed     ");
          return 1;
      }
  }

  ste = smmu_strtab_get_ste_for_sid(smmu, master->sid);

  /* MECID is at byte offset 32 (5th Qword), bits [319:304]*/
  uint64_t *ste_qword5 = (uint64_t *)(ste + STE_MECID_QWORD_OFF);

  /*Clear existing MECID bits */
  *ste_qword5 &= ~STE_MECID_MASK;

  /* Set new MECID */
  *ste_qword5 |= ((uint64_t)mecid << STE_MECID_SHIFT);

  smmu_tlbi_cached_ste(smmu);

  /* Issue a PREFETCH command so that new config for SID is fetched by SMMU */
  smmu_tlbi_prefetch_cfg(smmu);

  dump_strtab(ste);

  /* Disable the GPC before the Invalidation to avoid GPF
   * Note: Remove once making all the allocated memory GPI_ANY
   */
  uint32_t root_cr0;
  root_cr0 = val_el3_mmio_read(smmu->base + SMMU_ROOT_CR0);
  root_cr0 &= ~0x2ul;

  smmu_reg_write_sync(smmu, root_cr0, SMMU_ROOT_CR0, SMMU_ROOT_CR0_ACK);

  smmu_tlbi_cfgi(smmu);

  return 0;
}



/* END: merged from smmuv3_realm.c */

/* ==== Moved from ack_common.c ==== */

/* Root control fields are read-only while an earlier update is pending. */
uint32_t val_el3_smmu_root_cr0_read(uint64_t smmu_base, uint32_t *value)
{
    uint32_t timeout = SMMU_REG_POLL_TIMEOUT;
    uint32_t control;

    while (timeout--) {
        control = val_el3_mmio_read(smmu_base + SMMU_ROOT_CR0);
        if (val_el3_mmio_read(smmu_base + SMMU_ROOT_CR0_ACK) == control) {
            *value = control;
            return 0;
        }
    }
    return 1;
}

uint32_t val_el3_smmu_root_cr0_write(uint64_t smmu_base, uint32_t value)
{
    smmu_dev_t smmu = {0};
    uint32_t control;

    if (value & ~(SMMU_ROOT_ACCESSEN | SMMU_ROOT_GPCEN))
        return 1;
    if (val_el3_smmu_root_cr0_read(smmu_base, &control))
        return 1;
    smmu.base = smmu_base;

    /* Change GPCEN with access blocked, acknowledging it before ACCESSEN. */
    if ((control ^ value) & SMMU_ROOT_GPCEN) {
        control &= ~SMMU_ROOT_ACCESSEN;
        if (smmu_reg_write_sync(&smmu, control, SMMU_ROOT_CR0, SMMU_ROOT_CR0_ACK))
            return 1;
        control = value & ~SMMU_ROOT_ACCESSEN;
        if (smmu_reg_write_sync(&smmu, control, SMMU_ROOT_CR0, SMMU_ROOT_CR0_ACK))
            return 1;
    }
    return smmu_reg_write_sync(&smmu, value, SMMU_ROOT_CR0, SMMU_ROOT_CR0_ACK);
}

uint32_t val_el3_smmu_access_disable(uint64_t smmu_base)
{
    uint32_t control;

    if (val_el3_smmu_root_cr0_read(smmu_base, &control))
        return 1;
    return val_el3_smmu_root_cr0_write(smmu_base, control & ~SMMU_ROOT_ACCESSEN);
}

uint32_t val_el3_smmu_access_enable(uint64_t smmu_base)
{
    uint32_t control;

    if (val_el3_smmu_root_cr0_read(smmu_base, &control))
        return 1;
    return val_el3_smmu_root_cr0_write(smmu_base, control | SMMU_ROOT_ACCESSEN);
}

/* Return the latest pending event and producer snapshot; reject overflow before attribution. */
static uint32_t
smmu_last_rlm_event(uint64_t index)
{
    smmu_dev_t        *smmu;
    smmu_queue_type_t *queue;
    uint32_t           prod;
    uint32_t           cons;
    uint32_t           mask;
    uint64_t          *event;

    if (!g_smmu || index >= g_num_smmus)
        return 1;

    smmu  = &g_smmu[index];
    queue = &smmu->evnt_type;
    if (!smmu->base || !queue->base || queue->queue.log2nent >= 31u)
        return 1;

    /* A DMA response can precede publication of its Realm fault event. */
    if (smmu_cmdq_issue_cmd(smmu, CMDQ_OP_CMD_SYNC) ||
        smmu_cmdq_poll_until_consumed(smmu))
        return 1;

    prod = val_el3_mmio_read(smmu->base + SMMU_R_PAGE1_REG(smmu, SMMU_R_EVTQ_PROD));
    cons = val_el3_mmio_read(smmu->base + SMMU_R_PAGE1_REG(smmu, SMMU_R_EVTQ_CONS));
    if ((prod ^ cons) & (1u << 31)) /* Overflow makes attribution unreliable. */
        return 1;

    mask = (1u << queue->queue.log2nent) - 1u;

    /* Result slots: producer, event word 0 (ID/SID), and fault address. Empty means no event. */
    shared_data->shared_data_access[0].data = prod;
    shared_data->shared_data_access[1].data = 0;
    shared_data->shared_data_access[2].data = 0;
    if (((prod ^ cons) & ((mask << 1) | 1u)) == 0u)
        return 0;

    event = (uint64_t *)(queue->base + ((prod - 1u) & mask) * queue->entry_size);
    for (uint32_t i = 0; i < EVTQ_DWORDS_PER_ENT; ++i)
        val_el3_invalidate_cache(&event[i]);
    val_el3_mem_barrier();
    shared_data->shared_data_access[1].data = event[0];
    shared_data->shared_data_access[2].data = event[2];
    return 0;
}

/* Consume only the single event just attributed by the caller. */
static uint32_t
smmu_ack_rlm_event(uint64_t index, uint32_t expected_prod)
{
    smmu_dev_t *smmu;
    uint32_t    prod;
    uint32_t    cons;
    uint32_t    mask;

    if (!g_smmu || index >= g_num_smmus)
        return 1;

    smmu = &g_smmu[index];
    if (!smmu->base || smmu->evnt_type.queue.log2nent >= 31u)
        return 1;

    prod = val_el3_mmio_read(smmu->base + SMMU_R_PAGE1_REG(smmu, SMMU_R_EVTQ_PROD));
    cons = val_el3_mmio_read(smmu->base + SMMU_R_PAGE1_REG(smmu, SMMU_R_EVTQ_CONS));
    mask = (1u << (smmu->evnt_type.queue.log2nent + 1u)) - 1u;
    if (prod != expected_prod || ((prod ^ cons) & (1u << 31)) || ((prod - cons) & mask) != 1u)
        return 1;

    val_el3_mem_barrier();
    val_el3_mmio_write(smmu->base + SMMU_R_PAGE1_REG(smmu, SMMU_R_EVTQ_CONS), prod);
    return 0;
}

/* IHI0070 CMD_ATC_INV: SSV=0, Size=52 invalidates the entire address space. */
static uint32_t
smmu_rlm_atc_invalidate(uint32_t index, uint32_t sid)
{
    uint64_t    cmd[QUEUE_DWORDS_PER_ENT] = {0};
    smmu_dev_t *smmu;

    if (!g_smmu || index >= g_num_smmus || !g_smmu[index].base)
        return 1;

    smmu   = &g_smmu[index];
    cmd[0] = ((uint64_t)sid << 32) | 0x40u;
    cmd[1] = 52u;
    return smmu_cmdq_write_cmd(smmu, cmd) || smmu_cmdq_issue_cmd(smmu, CMDQ_OP_CMD_SYNC) ||
           smmu_cmdq_poll_until_consumed(smmu);
}

void val_el3_smmu_root_config_service(uint64_t arg0, uint64_t arg1, uint64_t arg2)
{
  uint64_t data;
  smmu_master_attributes_t smmu_attr;
  pgt_descriptor_t pgt_attr;
  uint64_t smmu_base;
  smmu_dev_t *smmu;
  uint32_t index;

  smmu_base = arg1;

  switch (arg0)
  {
       case SMMU_ROOT_RME_IMPL_CHK:
         INFO("SMMU base address & offset: 0x%lx \n", (uint64_t)smmu_base + SMMU_ROOT_IDRO);
         data = *(uint32_t *)(smmu_base + SMMU_ROOT_IDRO);
         INFO("SMMU ROOT IDRO: 0x%lx", data);
         shared_data->shared_data_access[0].data = data;
         break;
       case SMMU_GET_R_IDR3:
           data = val_el3_mmio_read(smmu_base + SMMU_ROOT_IDR0);
           data = VAL_EXTRACT_BITS(
               data, SMMU_ROOT_IDR0_BA_REALM_SHIFT, SMMU_ROOT_IDR0_BA_REALM_SHIFT + 9);
           data = val_el3_mmio_read(smmu_base + SMMU_REALM_PAGE0_OFFSET(data) + SMMU_R_IDR3);
           shared_data->shared_data_access[0].data = data;
           break;
       case SMMU_RLM_PGT_INIT:
         INFO("SMMU Realm Initialisation\n");
         val_el3_smmu_init(arg1, (uint64_t *)arg2);
         break;
       case SMMU_RLM_SMMU_MAP:
         INFO("SMMU realm page table map\n");
         memcpy((void *)&smmu_attr, (void *)arg1, sizeof(smmu_master_attributes_t));
         memcpy((void *)&pgt_attr, (void *)arg2, sizeof(pgt_descriptor_t));
         if (val_el3_smmu_rlm_map((smmu_master_attributes_t)smmu_attr, (pgt_descriptor_t)pgt_attr))
         {
              shared_data->status_code = 1;
              shared_data->error_code = smmu_attr.smmu_index;
              const char *msg = "EL3: SMMU Realm map failed";
              int i = 0; while (msg[i] && i < sizeof(shared_data->error_msg) - 1) {
                  shared_data->error_msg[i] = msg[i]; i++;
              }
              shared_data->error_msg[i] = '\0';
         }
         break;
       case SMMU_RLM_ATC_INV:
           shared_data->status_code = smmu_rlm_atc_invalidate((uint32_t)arg1, (uint32_t)arg2);
           break;
       case SMMU_RLM_EVENT_ACK:
           shared_data->status_code = smmu_ack_rlm_event(arg1, (uint32_t)arg2);
           break;
       case SMMU_RLM_EVENT_LAST:
           shared_data->status_code = smmu_last_rlm_event(arg1);
           break;
       case SMMU_RLM_SMMU_UNMAP:
         memcpy((void *)&smmu_attr, (void *)arg1, sizeof(smmu_master_attributes_t));
         if (val_el3_smmu_unmap(smmu_attr))
         {
              shared_data->status_code = 1;
              shared_data->error_code = smmu_attr.smmu_index;
              const char *msg = "EL3: SMMU Realm unmap failed";
              int i = 0; while (msg[i] && i < sizeof(shared_data->error_msg) - 1) {
                  shared_data->error_msg[i] = msg[i]; i++;
              }
              shared_data->error_msg[i] = '\0';
         }
         break;
       case SMMU_RLM_ADD_DPT_ENTRY:
          INFO("SMMU add DPT entry\n");
          if (val_el3_dpt_add_entry(arg1, arg2))
          {
              shared_data->status_code = 1;
              shared_data->error_code = VAL_EXTRACT_BITS(arg2, 32, 63);
              const char *msg = "EL3: SMMU DPT Add entry failed";
              int i = 0; while (msg[i] && i < sizeof(shared_data->error_msg) - 1) {
                  shared_data->error_msg[i] = msg[i]; i++;
              }
              shared_data->error_msg[i] = '\0';
          }
          break;
      case SMMU_RLM_DPTI:
          INFO("SMMU DPT Invalidate\n");
          if (val_el3_dpt_invalidate_all(arg1)) {
              shared_data->status_code = 1;
              shared_data->error_code = arg1;
              const char *msg = "EL3: SMMU DPT invalidation failed";
              int i = 0; while (msg[i] && i < sizeof(shared_data->error_msg) - 1) {
                  shared_data->error_msg[i] = msg[i]; i++;
              }
              shared_data->error_msg[i] = '\0';
          }
          break;
      case SMMU_CHECK_MEC_IMPL:
          smmu = NULL;
          for (index = 0; (g_smmu != NULL) && (index < g_num_smmus); index++) {
              if (g_smmu[index].base == arg1) {
                  smmu = &g_smmu[index];
                  break;
              }
          }
          if (smmu == NULL) {
              shared_data->status_code = 1;
              shared_data->error_code = arg1;
              break;
          }
          shared_data->shared_data_access[0].data = val_el3_smmu_supports_mec(smmu);
          break;
      case SMMU_GET_MECIDW:
          smmu = NULL;
          for (index = 0; (g_smmu != NULL) && (index < g_num_smmus); index++) {
              if (g_smmu[index].base == arg1) {
                  smmu = &g_smmu[index];
                  break;
              }
          }
          if (smmu == NULL) {
              shared_data->status_code = 1;
              shared_data->error_code = arg1;
              break;
          }
          shared_data->shared_data_access[0].data = val_el3_smmu_get_mecidw(smmu);
          break;
      case SMMU_CONFIG_MECID:
          memcpy((void *)&smmu_attr, (void *)arg1, sizeof(smmu_master_attributes_t));
          if (val_el3_smmu_set_rlm_ste_mecid((smmu_master_attributes_t)smmu_attr, arg2))
          {
              shared_data->status_code = 1;
              shared_data->error_code = smmu_attr.smmu_index;
              const char *msg = "EL3: SMMU Realm set MECID failed";
              int i = 0; while (msg[i] && i < sizeof(shared_data->error_msg) - 1) {
                  shared_data->error_msg[i] = msg[i]; i++;
              }
              shared_data->error_msg[i] = '\0';
          }
          break;
      case SMMU_RLM_GPT_INV:
          INFO("SMMU GPT invalidation\n");
          memcpy((void *)&smmu_attr, (void *)arg1, sizeof(smmu_master_attributes_t));
          if (val_el3_smmu_gpt_invalidate((smmu_master_attributes_t)smmu_attr))
          {
              shared_data->status_code = 1;
              shared_data->error_code = smmu_attr.smmu_index;
              const char *msg = "EL3: SMMU GPT invalidate failed";
              int i = 0; while (msg[i] && i < sizeof(shared_data->error_msg) - 1) {
                  shared_data->error_msg[i] = msg[i]; i++;
              }
              shared_data->error_msg[i] = '\0';
          }
          break;
      default:
          INFO(" Invalid SMMU ROOT register config\n");
          break;
  }
}
