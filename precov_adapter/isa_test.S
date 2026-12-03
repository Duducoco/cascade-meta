.section .text.init,"ax",@progbits
.option norvc
.global _start
.global signature_start
_start:
    .irp number,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24
        addi x\number, zero, 0
    .endr

    li x25, 0x6000
    csrs mstatus, x25
    csrw fcsr, zero
    li x25, FP_LEFT
    fmv.w.x ft0, x25
    li x25, FP_RIGHT
    fmv.w.x ft1, x25
    FP_SINGLE ft2, ft0, ft1
    fmv.x.w x1, ft2
    fcvt.d.s ft3, ft0
    fcvt.d.s ft4, ft1
    FP_DOUBLE ft5, ft3, ft4
    fmv.x.d x2, ft5
    csrr x3, fflags

    li x8, COMPRESSED_START
    .option push
    .option rvc
    c.addi x8, COMPRESSED_DELTA
    c.mv x4, x8
#if COMPRESSED_BRANCH
    c.beqz x9, compressed_done
#else
    c.j compressed_done
#endif
    c.li x4, 0
compressed_done:
    .option pop

    csrw satp, zero
    csrw medeleg, zero
    csrw mideleg, zero
    li x25, ((TEST_BASE >> 2) | 0x1fff)
    csrw pmpaddr0, x25
    li x25, 0x1f
    csrw pmpcfg0, x25
    la x25, machine_trap
    csrw mtvec, x25

    .macro exercise_mode mode, step
        li x25, 0x1800
        csrc mstatus, x25
        .if \mode
            li x25, 0x800
            csrs mstatus, x25
        .endif
        la x25, .Llower_mode\@
        csrw mepc, x25
        mret
.Llower_mode\@:
        addi x7, x7, \step
        ecall
    .endm

#if USER_FIRST
    exercise_mode 0, USER_STEP
    exercise_mode 1, SUPERVISOR_STEP
#else
    exercise_mode 1, SUPERVISOR_STEP
    exercise_mode 0, USER_STEP
#endif
    j signature_start

    .balign 4
machine_trap:
    csrr x25, mcause
    li x26, 9
    beq x25, x26, from_supervisor
    li x26, 8
    bne x25, x26, unexpected_trap
    mv x6, x25
    j return_to_machine
from_supervisor:
    mv x5, x25
return_to_machine:
    csrr x25, mepc
    addi x25, x25, 4
    csrw mepc, x25
    li x25, 0x1800
    csrs mstatus, x25
    mret
unexpected_trap:
    mv x24, x25
    j signature_start

    .balign 4
signature_start:
