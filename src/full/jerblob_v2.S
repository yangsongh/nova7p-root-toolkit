.section .rodata
.global jerblob_start
.global jerblob_end
.balign 16
jerblob_start:
.incbin "cve_v2.so"
jerblob_end:
