.section .rodata
.global su_blob_start
.global su_blob_end
.balign 16
su_blob_start:
.incbin "su_daemon_jer"
su_blob_end:
