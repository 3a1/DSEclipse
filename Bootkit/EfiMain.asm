.CODE

ALIGN 1

EXTERN AllocatePagesHook:PROC

EXTERN BootServices:QWORD
EXTERN ImageSize:QWORD

EXTERN ImagePages:QWORD
EXTERN ImageBase:QWORD

EXTERN AllocBase:QWORD
EXTERN AllocatePages:QWORD

;
; Purpose:
;
;   Entry point for DSEclipse.
;   Copies itself as a shellcode into the newly allocated memory 
;   region and places and inline hook on AllocatePages.
;
EfiMain PROC
    ; rcx = ImageHandle
    ; rdx = SystemTable

    ; Save BootServices
    mov     rax, [rdx+60h]
    mov     BootServices, rax

    ; Save AllocatePages
    mov     rax, [rax+28h]
    mov     AllocatePages, rax

    ; Align to the start of a page
    mov     rax, EfiMain
    and     rax, 0FFFFFFFFFFFFF000h

find_base:
    ; Is it DOS magic?
    cmp     word ptr [rax], 5A4Dh
    ; Yes? Go to found base
    je      found_base  

next_iter:
    ; Decrement the page
    sub     rax, 0100h
    jmp     find_base

found_base:
    ; Save ImageBase
    mov     ImageBase, rax

    ; Go to NT headers
    mov     ecx, dword ptr [rax+3Ch]
    mov     rdx, rax
    add     rdx, rcx

get_image_size:
    ; Get ImageSize
    add     rdx, 018h
    mov     ecx, [rdx+038h]

    ; Save ImageSize
    mov     eax, ecx
    mov     ImageSize, rax

    ; Convert size to pages
    add     ecx, 0FFFh
    shr     ecx, 12 

    ; Save ImagePages
    mov     eax, ecx
    mov     ImagePages, rax

allocate_memory:
    ; Get AllocatePages
    mov     rcx, BootServices
    mov     r10, [rcx+28h]

    ; Reserving memory for address out
    sub     rsp, 8 

    xor     ecx, ecx            ; arg1 = AllocateAnyPages
    mov     edx, 1              ; arg2 = EfiLoaderCode
    mov     r8,  ImagePages     ; arg3 = number of pages
    lea     r9,  [rsp]          ; arg4 = pointer to physical addr out

    ; Call AllocatePages
    call    r10

    ; Get allocated memory location
    mov     rax, [rsp]

    ; Restore stack
    add     rsp, 8

    ; Save allocated memory address
    mov     AllocBase, rax

copy_image:
    ; Set source
    mov     rsi, ImageBase
    ; Set destination
    mov     rdi, AllocBase
    ; Set size
    mov     rcx, ImageSize

copy_loop:
    ; Is copied everything?
    test    rcx, rcx
    ; Yes? Go to place hook
    je      place_hook
    
    ; Load 8 bytes from source
    mov     rax, [rsi]
    ; Copy them to the destination
    mov     [rdi], rax

    ; Move to the next 8 bytes chunk
    add     rsi, 8
    add     rdi, 8
    sub     rcx, 8
    jmp     copy_loop

place_hook:
    ; Get ImageBase
    mov     rax, ImageBase
    ; Get AllocatePagesHook address
    mov     rcx, AllocatePagesHook

    ; Calculate the relative offset to the hook function 
    sub     rcx, rax

    ; Calculate the hook address in AllocBase
    add     rcx, AllocBase

    ; Place a hook
    mov     rax, BootServices
    mov     [rax+28h], rcx

finish:
    ; Return success
    xor     eax, eax        ; EFI_SUCCESS == 0
    ret
EfiMain ENDP

END