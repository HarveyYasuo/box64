// SPDX-License-Identifier: MIT
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <errno.h>

#include "debug.h"
#include "box64context.h"
#include "box64cpu.h"
#include "emu/x64emu_private.h"
#include "x64emu.h"
#include "box64stack.h"
#include "callback.h"
#include "emu/x64run_private.h"
#include "x64trace.h"
#include "dynarec_native.h"

#include "arm64_printer.h"
#include "dynarec_arm64_private.h"
#include "dynarec_arm64_functions.h"
#include "../dynarec_helper.h"
#ifdef BOX64_WITH_RUST_CORE
#include "box64_rust.h"
#endif

// Fase 8.4 (Rust): palabras sueltas de los trucos LSL#16/#24 de
// cmp/test 8/16 bits, planificadas en Rust cuando está activo el core
// Rust y con fallback al macro C en caso contrario (mismo conteo:
// exactamente 1 palabra por EMIT en todas las pasadas).
static inline void tw_emit_lslw(dynarec_arm_t* dyn, int ninst, int rd, int rn, int sh)
{
#ifdef BOX64_WITH_RUST_CORE
    uint32_t w[6];
    uint32_t n = 0;
    if(box64_rust_arm64_alu_imm_seq(BOX64_ARM64_ALU_SHL, 0, 0, rd, rn, rd, sh, w, &n)==0 && n==1) {
        EMIT(w[0]);
        return;
    }
#endif
    LSLw(rd, rn, sh);
}
static inline void tw_emit_lsrw(dynarec_arm_t* dyn, int ninst, int rd, int rn, int sh)
{
#ifdef BOX64_WITH_RUST_CORE
    uint32_t w[6];
    uint32_t n = 0;
    if(box64_rust_arm64_alu_imm_seq(BOX64_ARM64_ALU_SHR, 0, 0, rd, rn, rd, sh, w, &n)==0 && n==1) {
        EMIT(w[0]);
        return;
    }
#endif
    LSRw(rd, rn, sh);
}
static inline void tw_emit_subsw_reg_lsl(dynarec_arm_t* dyn, int ninst, int rd, int rn, int rm, int sh)
{
#ifdef BOX64_WITH_RUST_CORE
    uint32_t w;
    if(box64_rust_arm64_addsub_reg_word(0, 1, 1, 0, rm, sh, rn, rd, &w)==0) {
        EMIT(w);
        return;
    }
#endif
    SUBSw_REG_LSL(rd, rn, rm, sh);
}
static inline void tw_emit_andsw_reg_lsl(dynarec_arm_t* dyn, int ninst, int rd, int rn, int rm, int sh)
{
#ifdef BOX64_WITH_RUST_CORE
    uint32_t w;
    if(box64_rust_arm64_logic_reg_word(0, 3, 0, 0, rm, sh, rn, rd, &w)==0) {
        EMIT(w);
        return;
    }
#endif
    ANDSw_REG_LSL(rd, rn, rm, sh);
}
static inline void tw_emit_subw_reg(dynarec_arm_t* dyn, int ninst, int rd, int rn, int rm)
{
#ifdef BOX64_WITH_RUST_CORE
    uint32_t w;
    if(box64_rust_arm64_addsub_reg_word(0, 1, 0, 0, rm, 0, rn, rd, &w)==0) {
        EMIT(w);
        return;
    }
#endif
    SUBw_REG(rd, rn, rm);
}
static inline void tw_emit_andw_reg(dynarec_arm_t* dyn, int ninst, int rd, int rn, int rm)
{
#ifdef BOX64_WITH_RUST_CORE
    uint32_t w;
    if(box64_rust_arm64_logic_reg_word(0, 0, 0, 0, rm, 0, rn, rd, &w)==0) {
        EMIT(w);
        return;
    }
#endif
    ANDw_REG(rd, rn, rm);
}

// emit CMP32 instruction, from cmp s1, s2, using s3 and s4 as scratch
void emit_cmp32(dynarec_arm_t* dyn, int ninst, rex_t rex, int s1, int s2, int s3, int s4, int s5)
{
    MAYUSE(s1); MAYUSE(s2);
    IFX_PENDOR0 {
        STRxw_U12(s1, xEmu, offsetof(x64emu_t, op1));
        STRxw_U12(s2, xEmu, offsetof(x64emu_t, op2));
        SET_DF(s4, rex.w?d_cmp64:d_cmp32);
    } else {
        SET_DFNONE();
    }
    IFX(X_AF) {
        ORNxw_REG(s3, s2, s1);  // s3 = ~op1 | op2
        BICxw(s4, s2, s1);      // s4 = ~op1 & op2
    }
    SUBSxw_REG(s5, s1, s2);   // res = s1 - s2
    IFX_PENDOR0 {
        STRxw_U12(s5, xEmu, offsetof(x64emu_t, res));
    }
    IFX(X_AF) {
        ANDxw_REG(s3, s3, s5);   // s3 = (~op1 | op2) & res
        ORRxw_REG(s3, s3, s4);   // s3 = (~op1 & op2) | ((~op1 | op2) & res)
        LSRxw(s4, s3, 3);
        BFIx(xFlags, s4, F_AF, 1);    // AF: bc & 0x08
    }
    IFX(X_ZF) {
        IFNATIVE(NF_EQ) {} else {
            CSETw(s4, cEQ);
            BFIw(xFlags, s4, F_ZF, 1);
        }
    }
    IFX(X_CF) {
        // inverted carry
        IFNATIVE(NF_CF) {
            GEN_INVERTED_CARRY();
        } else {
            CSETw(s4, cCC);
            BFIw(xFlags, s4, F_CF, 1);
        }
    }
    IFX(X_OF) {
        IFNATIVE(NF_VF) {} else {
            CSETw(s4, cVS);
            BFIw(xFlags, s4, F_OF, 1);
        }
    }
    IFX(X_SF) {
        IFNATIVE(NF_SF) {} else {
            LSRxw(s3, s5, (rex.w)?63:31);
            BFIw(xFlags, s3, F_SF, 1);
        }
    }
    IFX(X_PF) {
        emit_pf(dyn, ninst, s5, s4);
    }
}

// emit CMP32 instruction, from cmp s1 , c, using s3 and s4 as scratch, s5 as res, scratch holds c when needed (PEND/AF)
void emit_cmp32c(dynarec_arm_t* dyn, int ninst, rex_t rex, int s1, int64_t c, int scratch, int s3, int s4, int s5)
{
    MAYUSE(scratch);
#ifdef BOX64_WITH_RUST_CORE
    // Fase 8.3 (Rust): palabra SUBS (imm12 directa o por registro)
    // planificada en Rust. La materialización de c en `scratch` sigue
    // el patrón de emit_sub32c: hace falta si se guarda op2 (PEND), si
    // se calcula AF, o si el núcleo es por registro (n>1) — en el resto
    // de casos la forma imm12 no la necesita.
    {
        uint32_t words[6];
        uint32_t n = 0;
        if(box64_rust_arm64_cmp_imm_seq(rex.w, s5, s1, scratch, c, words, &n)==0 && n) {
            IFX_PENDOR0 {
                STRxw_U12(s1, xEmu, offsetof(x64emu_t, op1));
                MOV64xw(scratch, c);
                STRxw_U12(scratch, xEmu, offsetof(x64emu_t, op2));
                SET_DF(s4, rex.w?d_cmp64:d_cmp32);
            } else {
                SET_DFNONE();
            }
            IFX(X_AF) {
                IFX_PENDOR0 {} else { MOV64xw(scratch, c); }
                ORNxw_REG(s3, scratch, s1);  // s3 = ~op1 | op2
                BICxw(s4, scratch, s1);      // s4 = ~op1 & op2
            }
            if(n>1) {
                IFX_PENDOR0 {} else { IFX(X_AF) {} else { MOV64xw(scratch, c); } }
            }
            EMIT(words[n-1]);
            goto rust_cmp_done;
        }
    }
#endif
    MOV64xw(scratch, c);
    IFX_PENDOR0 {
        STRxw_U12(s1, xEmu, offsetof(x64emu_t, op1));
        STRxw_U12(scratch, xEmu, offsetof(x64emu_t, op2));
        SET_DF(s4, rex.w?d_cmp64:d_cmp32);
    } else {
        SET_DFNONE();
    }
    IFX(X_AF) {
        ORNxw_REG(s3, scratch, s1);  // s3 = ~op1 | op2
        BICxw(s4, scratch, s1);      // s4 = ~op1 & op2
    }
    SUBSxw_REG(s5, s1, scratch);   // res = s1 - c
#ifdef BOX64_WITH_RUST_CORE
    rust_cmp_done:
#endif
    IFX_PENDOR0 {
        STRxw_U12(s5, xEmu, offsetof(x64emu_t, res));
    }
    IFX(X_AF) {
        ANDxw_REG(s3, s3, s5);   // s3 = (~op1 | op2) & res
        ORRxw_REG(s3, s3, s4);   // s3 = (~op1 & op2) | ((~op1 | op2) & res)
        LSRxw(s4, s3, 3);
        BFIx(xFlags, s4, F_AF, 1);    // AF: bc & 0x08
    }
    IFX(X_ZF) {
        IFNATIVE(NF_EQ) {} else {
            CSETw(s4, cEQ);
            BFIw(xFlags, s4, F_ZF, 1);
        }
    }
    IFX(X_CF) {
        // inverted carry
        IFNATIVE(NF_CF) {
            GEN_INVERTED_CARRY();
        } else {
            CSETw(s4, cCC);
            BFIw(xFlags, s4, F_CF, 1);
        }
    }
    IFX(X_OF) {
        IFNATIVE(NF_VF) {} else {
            CSETw(s4, cVS);
            BFIw(xFlags, s4, F_OF, 1);
        }
    }
    IFX(X_SF) {
        IFNATIVE(NF_SF) {} else {
            LSRxw(s3, s5, (rex.w)?63:31);
            BFIw(xFlags, s3, F_SF, 1);
        }
    }
    IFX(X_PF) {
        emit_pf(dyn, ninst, s5, s4);
    }
}

// emit CMP32 instruction, from cmp s1 , 0, using s3 and s4 as scratch
void emit_cmp32_0(dynarec_arm_t* dyn, int ninst, rex_t rex, int s1, int s3, int s4)
{
    IFX_PENDOR0 {
        MOV64xw(s4, 0);
        STRxw_U12(s1, xEmu, offsetof(x64emu_t, op1));
        STRxw_U12(s4, xEmu, offsetof(x64emu_t, op2));
        STRxw_U12(s1, xEmu, offsetof(x64emu_t, res));
        SET_DF(s4, rex.w?d_cmp64:d_cmp32);
    } else {
        SET_DFNONE();
    }
    SUBSxw_U12(s3, s1, 0);   // res = s1 - 0
    // and now the tricky ones (and mostly unused), PF and AF
    // bc = (res & (~d | s)) | (~d & s) => is 0 here...
    IFX(X_CF) {
        IFNATIVE(NF_CF) {
            GEN_INVERTED_CARRY();
        } else {
            BFCw(xFlags, F_CF, 1);
        }
    }
    IFX(X_OF) {
        IFNATIVE(NF_VF) {} else {
            BFCw(xFlags, F_OF, 1);
        }
    }
    IFX(X_AF) {
        BFCw(xFlags, F_AF, 1);
    }
    IFX(X_ZF) {
        IFNATIVE(NF_EQ) {} else {
            CSETw(s4, cEQ);
            BFIw(xFlags, s4, F_ZF, 1);
        }
    }
    IFX(X_SF) {
        IFNATIVE(NF_SF) {} else {
            LSRxw(s3, s1, (rex.w)?63:31);
            BFIw(xFlags, s3, F_SF, 1);
        }
    }
    IFX(X_PF) {
        emit_pf(dyn, ninst, s1, s4);
    }
}

// emit CMP16 instruction, from cmp s1, s2, using s3 and s4 as scratch
void emit_cmp16(dynarec_arm_t* dyn, int ninst, int s1, int s2, int s3, int s4, int s5)
{
    MAYUSE(s1); MAYUSE(s2);
    IFX_PENDOR0 {
        STRH_U12(s1, xEmu, offsetof(x64emu_t, op1));
        STRH_U12(s2, xEmu, offsetof(x64emu_t, op2));
        SET_DF(s3, d_cmp16);
    } else {
        SET_DFNONE();
    }
    IFX(X_AF) {
        ORNw_REG(s3, s2, s1);  // s3 = ~op1 | op2
        BICw(s4, s2, s1);      // s4 = ~op1 & op2
    }
    IFX(X_CF|X_ZF|X_SF|X_OF) {
        tw_emit_lslw(dyn, ninst, s5, s1, 16);
        tw_emit_subsw_reg_lsl(dyn, ninst, s5, s5, s2, 16);
        IFX(X_AF) {
            ANDw_REG_LSR(s3, s3, s5, 16);   // s3 = (~op1 | op2) & res
            ORRw_REG(s3, s3, s4);   // s3 = (~op1 & op2) | ((~op1 | op2) & res)
            LSRw(s4, s3, 3);
            BFIx(xFlags, s4, F_AF, 1);    // AF: bc & 0x08
        }
        IFX(X_ZF) {
            IFNATIVE(NF_EQ) {} else {
                CSETw(s4, cEQ);
                BFIw(xFlags, s4, F_ZF, 1);
            }
        }
        IFX(X_CF) {
            // inverted carry
            IFNATIVE(NF_CF) {
                GEN_INVERTED_CARRY();
            } else {
                CSETw(s4, cCC);
                BFIw(xFlags, s4, F_CF, 1);
            }
        }
        IFX(X_OF) {
            IFNATIVE(NF_VF) {} else {
                CSETw(s4, cVS);
                BFIw(xFlags, s4, F_OF, 1);
            }
        }
        IFX(X_SF) {
            IFNATIVE(NF_SF) {} else {
                CSETw(s4, cMI);
                BFIw(xFlags, s4, F_SF, 1);
            }
        }
        IFX(X_PF|X_PEND) {
            tw_emit_lsrw(dyn, ninst, s5, s5, 16);
        }
    } else {
        tw_emit_subw_reg(dyn, ninst, s5, s1, s2);   // res = s1 - s2
        IFX(X_AF) {
            ANDw_REG(s3, s3, s5);   // s3 = (~op1 | op2) & res
            ORRw_REG(s3, s3, s4);   // s3 = (~op1 & op2) | ((~op1 | op2) & res)
            LSRw(s4, s3, 3);
            BFIx(xFlags, s4, F_AF, 1);    // AF: bc & 0x08
        }
    }
    IFX_PENDOR0 {
        STRH_U12(s5, xEmu, offsetof(x64emu_t, res));
    }
    IFX(X_PF) {
        emit_pf(dyn, ninst, s5, s4);
    }
}

// emit CMP16 instruction, from cmp s1 , #0, using s3 and s4 as scratch
void emit_cmp16_0(dynarec_arm_t* dyn, int ninst, int s1, int s3, int s4)
{
    IFX_PENDOR0 {
        MOV32w(s3, 0);
        STRH_U12(s1, xEmu, offsetof(x64emu_t, op1));
        STRH_U12(s3, xEmu, offsetof(x64emu_t, op2));
        STRH_U12(s1, xEmu, offsetof(x64emu_t, res));
        SET_DF(s3, d_cmp16);
    } else {
        SET_DFNONE();
    }
    // bc = (res & (~d | s)) | (~d & s) = 0
    IFX(X_CF | X_AF | X_OF) {
        MOV32w(s3, (1<<F_CF)|(1<<F_AF)|(1<<F_OF));
        BICw(xFlags, xFlags, s3);
    }
    COMP_ZFSF(s1, 16)
    IFX(X_PF) {
        emit_pf(dyn, ninst, s1, s4);
    }
}
// emit CMP8 instruction, from cmp s1, s2, using s3 and s4 as scratch
void emit_cmp8(dynarec_arm_t* dyn, int ninst, int s1, int s2, int s3, int s4, int s5)
{
    MAYUSE(s1); MAYUSE(s2);
    IFX_PENDOR0 {
        STRB_U12(s1, xEmu, offsetof(x64emu_t, op1));
        STRB_U12(s2, xEmu, offsetof(x64emu_t, op2));
        SET_DF(s3, d_cmp8);
    } else {
        SET_DFNONE();
    }
    IFX(X_AF) {
        ORNw_REG(s3, s2, s1);  // s3 = ~op1 | op2
        BICw(s4, s2, s1);      // s4 = ~op1 & op2
    }
    IFX(X_CF|X_ZF|X_SF|X_OF) {
        tw_emit_lslw(dyn, ninst, s5, s1, 24);
        tw_emit_subsw_reg_lsl(dyn, ninst, s5, s5, s2, 24);
        IFX(X_AF) {
            ANDw_REG_LSR(s3, s3, s5, 24);   // s3 = (~op1 | op2) & res
            ORRw_REG(s3, s3, s4);   // s3 = (~op1 & op2) | ((~op1 | op2) & res)
            LSRw(s4, s3, 3);
            BFIx(xFlags, s4, F_AF, 1);    // AF: bc & 0x08
        }
        IFX(X_ZF) {
            IFNATIVE(NF_EQ) {} else {
                CSETw(s4, cEQ);
                BFIw(xFlags, s4, F_ZF, 1);
            }
        }
        IFX(X_CF) {
            // inverted carry
            IFNATIVE(NF_CF) {
                GEN_INVERTED_CARRY();
            } else {
                CSETw(s4, cCC);
                BFIw(xFlags, s4, F_CF, 1);
            }
        }
        IFX(X_OF) {
            IFNATIVE(NF_VF) {} else {
                CSETw(s4, cVS);
                BFIw(xFlags, s4, F_OF, 1);
            }
        }
        IFX(X_SF) {
            IFNATIVE(NF_SF) {} else {
                CSETw(s4, cMI);
                BFIw(xFlags, s4, F_SF, 1);
            }
        }
        IFX(X_PF|X_PEND) {
            tw_emit_lsrw(dyn, ninst, s5, s5, 24);
        }
    } else {
        tw_emit_subw_reg(dyn, ninst, s5, s1, s2);   // res = s1 - s2
        IFX(X_AF) {
            ANDw_REG(s3, s3, s5);   // s3 = (~op1 | op2) & res
            ORRw_REG(s3, s3, s4);   // s3 = (~op1 & op2) | ((~op1 | op2) & res)
            LSRw(s4, s3, 3);
            BFIx(xFlags, s4, F_AF, 1);    // AF: bc & 0x08
        }
    }
    IFX_PENDOR0 {
        STRB_U12(s5, xEmu, offsetof(x64emu_t, res));
    }
    IFX(X_PF) {
        emit_pf(dyn, ninst, s5, s4);
    }
}
// emit CMP8 instruction, from cmp s1 , c, using s3 and s4 as scratch, s5 as res, scratch holds c (Fase 8.4)
void emit_cmp8c(dynarec_arm_t* dyn, int ninst, int s1, uint8_t c, int scratch, int s3, int s4, int s5)
{
    MAYUSE(s1); MAYUSE(scratch);
    MOV32w(scratch, c);
    IFX_PENDOR0 {
        STRB_U12(s1, xEmu, offsetof(x64emu_t, op1));
        STRB_U12(scratch, xEmu, offsetof(x64emu_t, op2));
        SET_DF(s3, d_cmp8);
    } else {
        SET_DFNONE();
    }
    IFX(X_AF) {
        ORNw_REG(s3, scratch, s1);  // s3 = ~op1 | op2
        BICw(s4, scratch, s1);      // s4 = ~op1 & op2
    }
    IFX(X_CF|X_ZF|X_SF|X_OF) {
        tw_emit_lslw(dyn, ninst, s5, s1, 24);
        tw_emit_subsw_reg_lsl(dyn, ninst, s5, s5, scratch, 24);
        IFX(X_AF) {
            ANDw_REG_LSR(s3, s3, s5, 24);   // s3 = (~op1 | op2) & res
            ORRw_REG(s3, s3, s4);   // s3 = (~op1 & op2) | ((~op1 | op2) & res)
            LSRw(s4, s3, 3);
            BFIx(xFlags, s4, F_AF, 1);    // AF: bc & 0x08
        }
        IFX(X_ZF) {
            IFNATIVE(NF_EQ) {} else {
                CSETw(s4, cEQ);
                BFIw(xFlags, s4, F_ZF, 1);
            }
        }
        IFX(X_CF) {
            // inverted carry
            IFNATIVE(NF_CF) {
                GEN_INVERTED_CARRY();
            } else {
                CSETw(s4, cCC);
                BFIw(xFlags, s4, F_CF, 1);
            }
        }
        IFX(X_OF) {
            IFNATIVE(NF_VF) {} else {
                CSETw(s4, cVS);
                BFIw(xFlags, s4, F_OF, 1);
            }
        }
        IFX(X_SF) {
            IFNATIVE(NF_SF) {} else {
                CSETw(s4, cMI);
                BFIw(xFlags, s4, F_SF, 1);
            }
        }
        IFX(X_PF|X_PEND) {
            tw_emit_lsrw(dyn, ninst, s5, s5, 24);
        }
    } else {
        tw_emit_subw_reg(dyn, ninst, s5, s1, scratch);   // res = s1 - c
        IFX(X_AF) {
            ANDw_REG(s3, s3, s5);   // s3 = (~op1 | op2) & res
            ORRw_REG(s3, s3, s4);   // s3 = (~op1 & op2) | ((~op1 | op2) & res)
            LSRw(s4, s3, 3);
            BFIx(xFlags, s4, F_AF, 1);    // AF: bc & 0x08
        }
    }
    IFX_PENDOR0 {
        STRB_U12(s5, xEmu, offsetof(x64emu_t, res));
    }
    IFX(X_PF) {
        emit_pf(dyn, ninst, s5, s4);
    }
}

// emit CMP8 instruction, from cmp s1 , 0, using s3 and s4 as scratch
void emit_cmp8_0(dynarec_arm_t* dyn, int ninst, int s1, int s3, int s4)
{
    IFX_PENDOR0 {
        STRB_U12(s1, xEmu, offsetof(x64emu_t, op1));
        MOV32w(s4, 0);
        STRB_U12(s4, xEmu, offsetof(x64emu_t, op2));
        STRB_U12(s1, xEmu, offsetof(x64emu_t, res));
        SET_DF(s3, d_cmp8);
    } else {
        SET_DFNONE();
    }
    // bc = (res & (~d | s)) | (~d & s) = 0
    IFX(X_CF | X_AF | X_OF) {
        MOV32w(s3, (1<<F_CF)|(1<<F_AF)|(1<<F_OF));
        BICw(xFlags, xFlags, s3);
    }
    COMP_ZFSF(s1, 8)
    IFX(X_PF) {
        emit_pf(dyn, ninst, s1, s4);
    }
}

// emit TEST32 instruction, from test s1, s2, using s3 and s4 as scratch
void emit_test32(dynarec_arm_t* dyn, int ninst, rex_t rex, int s1, int s2, int s3, int s4)
{
    MAYUSE(s1); MAYUSE(s2); MAYUSE(s3); MAYUSE(s4);
    IFX_PENDOR0 {
        SET_DF(s3, rex.w?d_tst64:d_tst32);
    } else {
        SET_DFNONE();
    }
    IFX(X_CF) {
        IFNATIVE(NF_CF) {} else {
            BFCw(xFlags, F_CF, 1);
        }
    }
    IFX(X_OF) {
        IFNATIVE(NF_VF) {} else {
            BFCw(xFlags, F_OF, 1);
        }
    }
    IFX(X_AF) {
        BFCw(xFlags, F_AF, 1);
    }
    ANDSxw_REG(s3, s1, s2);   // res = s1 & s2
    IFX_PENDOR0 {
        STRxw_U12(s3, xEmu, offsetof(x64emu_t, res));
    }
    IFX(X_ZF) {
        IFNATIVE(NF_EQ) {} else {
            CSETw(s4, cEQ);
            BFIw(xFlags, s4, F_ZF, 1);
        }
    }
    IFX(X_SF) {
        IFNATIVE(NF_SF) {} else {
            LSRxw(s4, s3, rex.w?63:31);
            BFIw(xFlags, s4, F_SF, 1);
        }
    }
    IFX(X_PF) {
        emit_pf(dyn, ninst, s3, s4);
    }
}

// emit TEST32 instruction, from test s1, s2, using s3 and s4 as scratch
void emit_test32c(dynarec_arm_t* dyn, int ninst, rex_t rex, int s1, int64_t c, int s3, int s4)
{
    MAYUSE(s1); MAYUSE(s3); MAYUSE(s4);
    int mask = convert_bitmask_xw(c);
    IFX_PENDOR0 {
        SET_DF(s3, rex.w?d_tst64:d_tst32);
    } else {
        SET_DFNONE();
    }
    IFX(X_CF) {
        IFNATIVE(NF_CF) {} else {
            BFCw(xFlags, F_CF, 1);
        }
    }
    IFX(X_OF) {
        IFNATIVE(NF_VF) {} else {
            BFCw(xFlags, F_OF, 1);
        }
    }
    IFX(X_AF) {
        BFCw(xFlags, F_AF, 1);
    }
#ifdef BOX64_WITH_RUST_CORE
    // Fase 8.3 (Rust): núcleo ANDS (bitmask o materializar+reg)
    // planificado en Rust; el resto (flags) sigue en C.
    {
        uint32_t words[6];
        uint32_t n = 0;
        if(box64_rust_arm64_tst_imm_seq(rex.w, s3, s1, s3, c, words, &n)==0) {
            for(uint32_t i=0; i<n; ++i) EMIT(words[i]);
        } else if(mask) {
            ANDSxw_mask(s3, s1, (mask>>12)&1, mask&0x3F, (mask>>6)&0x3F);
        } else {
            MOV64xw(s3, c);
            ANDSxw_REG(s3, s1, s3);   // res = s1 & s2
        }
    }
#else
    if(mask) {
        ANDSxw_mask(s3, s1, (mask>>12)&1, mask&0x3F, (mask>>6)&0x3F);
    } else {
        MOV64xw(s3, c);
        ANDSxw_REG(s3, s1, s3);   // res = s1 & s2
    }
#endif
    IFX_PENDOR0 {
        STRxw_U12(s3, xEmu, offsetof(x64emu_t, res));
    }
    IFX(X_ZF) {
        IFNATIVE(NF_EQ) {} else {
            CSETw(s4, cEQ);
            BFIw(xFlags, s4, F_ZF, 1);
        }
    }
    IFX(X_SF) {
        IFNATIVE(NF_SF) {} else {
            LSRxw(s4, s3, rex.w?63:31);
            BFIw(xFlags, s4, F_SF, 1);
        }
    }
    IFX(X_PF) {
        emit_pf(dyn, ninst, s3, s4);
    }
}

// emit TEST16 instruction, from test s1, s2, using s3 and s4 as scratch
void emit_test16(dynarec_arm_t* dyn, int ninst, int s1, int s2, int s3, int s4)
{
    MAYUSE(s1); MAYUSE(s2);
    IFX_PENDOR0 {
        SET_DF(s3, d_tst16);
    } else {
        SET_DFNONE();
    }
    IFX(X_CF|X_ZF|X_SF|X_OF) {
        tw_emit_lslw(dyn, ninst, s3, s1, 16);
        tw_emit_andsw_reg_lsl(dyn, ninst, s3, s3, s2, 16);
        IFX(X_ZF) {
            IFNATIVE(NF_EQ) {} else {
                CSETw(s4, cEQ);
                BFIw(xFlags, s4, F_ZF, 1);
            }
        }
        IFX(X_CF) {
            IFNATIVE(NF_CF) {} else {BFCw(xFlags, F_CF, 1);}
        }
        IFX(X_OF) {
            IFNATIVE(NF_VF) {} else {BFCw(xFlags, F_OF, 1);}
        }
        IFX(X_SF) {
            IFNATIVE(NF_SF) {} else {
                CSETw(s4, cMI);
                BFIw(xFlags, s4, F_SF, 1);
            }
        }
        IFX(X_PF|X_PEND) {
            tw_emit_lsrw(dyn, ninst, s3, s3, 16);
        }
    } else {
        tw_emit_andw_reg(dyn, ninst, s3, s1, s2);   // res = s1 & s2
    }
    IFX(X_AF) {
        BFCw(xFlags, F_AF, 1);
    }
    IFX_PENDOR0 {
        STRH_U12(s3, xEmu, offsetof(x64emu_t, res));
    }
    IFX(X_PF) {
        emit_pf(dyn, ninst, s3, s4);
    }
}

// emit TEST16 instruction, from test s1, s2, using s3 and s4 as scratch
void emit_test16c(dynarec_arm_t* dyn, int ninst, int s1, uint32_t c, int s3, int s4)
{
    MAYUSE(s1);
    int mask = 0;
    IFX_PENDOR0 {
        SET_DF(s3, d_tst16);
    } else {
        SET_DFNONE();
    }
    IFX(X_CF|X_ZF|X_SF|X_OF) {
        tw_emit_lslw(dyn, ninst, s3, s1, 16);
        mask = convert_bitmask_w(c<<16);
        if(mask) {
#ifdef BOX64_WITH_RUST_CORE
            // Fase 8.4 (Rust): ANDSw_mask planificado (imm = c<<16).
            {
                uint32_t words[6];
                uint32_t n = 0;
                if(box64_rust_arm64_tst_imm_seq(0, s3, s3, s4, (int64_t)(uint32_t)(c<<16), words, &n)==0 && n==1) {
                    EMIT(words[0]);
                } else {
                    ANDSw_mask(s3, s3, mask&0x3F, (mask>>6)&0x3F);
                }
            }
#else
            ANDSw_mask(s3, s3, mask&0x3F, (mask>>6)&0x3F);
#endif
        } else {
            MOV32w(s4, c);
            tw_emit_andsw_reg_lsl(dyn, ninst, s3, s3, s4, 16);
        }
        IFX(X_ZF) {
            IFNATIVE(NF_EQ) {} else {
                CSETw(s4, cEQ);
                BFIw(xFlags, s4, F_ZF, 1);
            }
        }
        IFX(X_CF) {
            IFNATIVE(NF_CF) {} else {BFCw(xFlags, F_CF, 1);}
        }
        IFX(X_OF) {
            IFNATIVE(NF_VF) {} else {BFCw(xFlags, F_OF, 1);}
        }
        IFX(X_SF) {
            IFNATIVE(NF_SF) {} else {
                CSETw(s4, cMI);
                BFIw(xFlags, s4, F_SF, 1);
            }
        }
        IFX(X_PF|X_PEND) {
            tw_emit_lsrw(dyn, ninst, s3, s3, 16);
        }
    } else {
        mask = convert_bitmask_w(c);
        if(mask) {
#ifdef BOX64_WITH_RUST_CORE
            // Fase 8.4 (Rust): ANDw_mask planificado.
            {
                uint32_t words[6];
                uint32_t n = 0;
                if(box64_rust_arm64_alu_imm_seq(BOX64_ARM64_ALU_AND, 0, 0, s3, s1, s3, (int64_t)c, words, &n)==0 && n==1) {
                    EMIT(words[0]);
                } else {
                    ANDw_mask(s3, s1, mask&0x3F, (mask>>6)&0x3F);
                }
            }
#else
            ANDw_mask(s3, s1, mask&0x3F, (mask>>6)&0x3F);
#endif
        } else {
            MOV32w(s3, c);
            ANDw_REG(s3, s1, s3);   // res = s1 & s2
        }
    }
    IFX(X_AF) {
        BFCw(xFlags, F_AF, 1);
    }
    IFX_PENDOR0 {
        STRH_U12(s3, xEmu, offsetof(x64emu_t, res));
    }
    IFX(X_PF) {
        emit_pf(dyn, ninst, s3, s4);
    }
}

// emit TEST8 instruction, from test s1, s2, using s3 and s4 as scratch
void emit_test8(dynarec_arm_t* dyn, int ninst, int s1, int s2, int s3, int s4)
{
    MAYUSE(s1); MAYUSE(s2);
    IFX_PENDOR0 {
        SET_DF(s3, d_tst8);
    } else {
        SET_DFNONE();
    }
    IFX(X_CF|X_ZF|X_SF|X_OF) {
        tw_emit_lslw(dyn, ninst, s3, s1, 24);
        tw_emit_andsw_reg_lsl(dyn, ninst, s3, s3, s2, 24);
        IFX(X_ZF) {
            IFNATIVE(NF_EQ) {} else {
                CSETw(s4, cEQ);
                BFIw(xFlags, s4, F_ZF, 1);
            }
        }
        IFX(X_CF) {
            IFNATIVE(NF_CF) {} else {BFCw(xFlags, F_CF, 1);}
        }
        IFX(X_OF) {
            IFNATIVE(NF_VF) {} else {BFCw(xFlags, F_OF, 1);}
        }
        IFX(X_SF) {
            IFNATIVE(NF_SF) {} else {
                CSETw(s4, cMI);
                BFIw(xFlags, s4, F_SF, 1);
            }
        }
        IFX(X_PF|X_PEND) {
            tw_emit_lsrw(dyn, ninst, s3, s3, 24);
        }
    } else {
        tw_emit_andw_reg(dyn, ninst, s3, s1, s2);   // res = s1 & s2
    }
    IFX(X_AF) {
        BFCw(xFlags, F_AF, 1);
    }
    IFX_PENDOR0 {
        STRB_U12(s3, xEmu, offsetof(x64emu_t, res));
    }
    IFX(X_PF) {
        emit_pf(dyn, ninst, s3, s4);
    }
}

// emit TEST8 instruction, from test s1, s2, using s3, s4 and s5 as scratch
void emit_test8c(dynarec_arm_t* dyn, int ninst, int s1, uint32_t c, int s3, int s4)
{
    MAYUSE(s1);
    int mask = 0;
    IFX_PENDOR0 {
        SET_DF(s3, d_tst8);
    } else {
        SET_DFNONE();
    }
    IFX(X_CF|X_ZF|X_SF|X_OF) {
        tw_emit_lslw(dyn, ninst, s3, s1, 24);
        mask = convert_bitmask_w(c<<24);
        if(mask) {
#ifdef BOX64_WITH_RUST_CORE
            // Fase 8.4 (Rust): ANDSw_mask planificado (imm = c<<24).
            {
                uint32_t words[6];
                uint32_t n = 0;
                if(box64_rust_arm64_tst_imm_seq(0, s3, s3, s4, (int64_t)(uint32_t)(c<<24), words, &n)==0 && n==1) {
                    EMIT(words[0]);
                } else {
                    ANDSw_mask(s3, s3, mask&0x3F, (mask>>6)&0x3F);
                }
            }
#else
            ANDSw_mask(s3, s3, mask&0x3F, (mask>>6)&0x3F);
#endif
        } else {
            MOV32w(s4, c);
            tw_emit_andsw_reg_lsl(dyn, ninst, s3, s3, s4, 24);
        }
        IFX(X_ZF) {
            IFNATIVE(NF_EQ) {} else {
                CSETw(s4, cEQ);
                BFIw(xFlags, s4, F_ZF, 1);
            }
        }
        IFX(X_CF) {
            IFNATIVE(NF_CF) {} else {BFCw(xFlags, F_CF, 1);}
        }
        IFX(X_OF) {
            IFNATIVE(NF_VF) {} else {BFCw(xFlags, F_OF, 1);}
        }
        IFX(X_SF) {
            IFNATIVE(NF_SF) {} else {
                CSETw(s4, cMI);
                BFIw(xFlags, s4, F_SF, 1);
            }
        }
        IFX(X_PF|X_PEND) {
            tw_emit_lsrw(dyn, ninst, s3, s3, 24);
        }
    } else {
        mask = convert_bitmask_w(c);
        if(mask) {
#ifdef BOX64_WITH_RUST_CORE
            // Fase 8.4 (Rust): ANDw_mask planificado.
            {
                uint32_t words[6];
                uint32_t n = 0;
                if(box64_rust_arm64_alu_imm_seq(BOX64_ARM64_ALU_AND, 0, 0, s3, s1, s3, (int64_t)c, words, &n)==0 && n==1) {
                    EMIT(words[0]);
                } else {
                    ANDw_mask(s3, s1, mask&0x3F, (mask>>6)&0x3F);
                }
            }
#else
            ANDw_mask(s3, s1, mask&0x3F, (mask>>6)&0x3F);
#endif
        } else {
            MOV32w(s3, c);
            ANDw_REG(s3, s1, s3);   // res = s1 & s2
        }
    }
    IFX(X_AF) {
        BFCw(xFlags, F_AF, 1);
    }
    IFX_PENDOR0 {
        STRB_U12(s3, xEmu, offsetof(x64emu_t, res));
    }
    IFX(X_PF) {
        emit_pf(dyn, ninst, s3, s4);
    }
}
