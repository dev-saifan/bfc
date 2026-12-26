#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <process.h>
#define DEFAULT_OUT "a.exe"
#define PATH_SEP '\\'
#else
#include <unistd.h>
#define DEFAULT_OUT "a.out"
#define PATH_SEP '/'
#endif

#define TAPE_SIZE 30000

struct Op {
    char type;
    int val;
};

struct OpVec {
    struct Op *data;
    size_t len;
    size_t cap;
};

struct IntVec {
    int *data;
    size_t len;
    size_t cap;
};

static int op_push(struct OpVec *v, char type, int val) {
    struct Op *tmp;
    size_t new_cap;

    if (v->len == v->cap) {
        new_cap = (v->cap == 0) ? 1024 : v->cap * 2;
        tmp = (struct Op *)realloc(v->data, new_cap * sizeof(struct Op));
        if (tmp == NULL) {
            return 0;
        }
        v->data = tmp;
        v->cap = new_cap;
    }
    v->data[v->len].type = type;
    v->data[v->len].val = val;
    v->len++;
    return 1;
}

static int int_push(struct IntVec *v, int val) {
    int *tmp;
    size_t new_cap;

    if (v->len == v->cap) {
        new_cap = (v->cap == 0) ? 64 : v->cap * 2;
        tmp = (int *)realloc(v->data, new_cap * sizeof(int));
        if (tmp == NULL) {
            return 0;
        }
        v->data = tmp;
        v->cap = new_cap;
    }
    v->data[v->len] = val;
    v->len++;
    return 1;
}

static int compile_to_c(FILE *in, FILE *out) {
    struct OpVec ops;
    struct IntVec stack;
    int c;
    int line;
    int col;
    int next_label;
    int label;
    size_t i;

    ops.data = NULL;
    ops.len = 0;
    ops.cap = 0;
    stack.data = NULL;
    stack.len = 0;
    stack.cap = 0;

    line = 1;
    col = 0;
    next_label = 0;

    while ((c = fgetc(in)) != EOF) {
        if (c == '\n') {
            line++;
            col = 0;
            continue;
        }
        col++;

        if (c == '+' || c == '-') {
            int delta;
            delta = (c == '+') ? 1 : -1;
            if (ops.len > 0 && ops.data[ops.len - 1].type == '+') {
                ops.data[ops.len - 1].val += delta;
                if (ops.data[ops.len - 1].val == 0) {
                    ops.len--;
                }
            } else if (!op_push(&ops, '+', delta)) {
                goto oom;
            }
        } else if (c == '>' || c == '<') {
            int delta;
            delta = (c == '>') ? 1 : -1;
            if (ops.len > 0 && ops.data[ops.len - 1].type == '>') {
                ops.data[ops.len - 1].val += delta;
                if (ops.data[ops.len - 1].val == 0) {
                    ops.len--;
                }
            } else if (!op_push(&ops, '>', delta)) {
                goto oom;
            }
        } else if (c == '.' || c == ',') {
            if (!op_push(&ops, (char)c, 0)) {
                goto oom;
            }
        } else if (c == '[') {
            label = next_label++;
            if (!int_push(&stack, label) || !op_push(&ops, '[', label)) {
                goto oom;
            }
        } else if (c == ']') {
            if (stack.len == 0) {
                fprintf(stderr, "bfc: unmatched ']' at line %d, col %d\n", line, col);
                goto fail;
            }
            label = stack.data[--stack.len];
            if (ops.len >= 2 &&
                ops.data[ops.len - 2].type == '[' &&
                ops.data[ops.len - 1].type == '+' &&
                (ops.data[ops.len - 1].val == 1 || ops.data[ops.len - 1].val == -1)) {
                ops.len -= 2;
                if (!op_push(&ops, '0', 0)) {
                    goto oom;
                }
            } else if (!op_push(&ops, ']', label)) {
                goto oom;
            }
        }
    }

    if (stack.len != 0) {
        fprintf(stderr, "bfc: %lu unmatched '[' bracket(s)\n",
                (unsigned long)stack.len);
        goto fail;
    }

    fprintf(out, "#include <stdio.h>\n\n");
    fprintf(out, "int main(void) {\n");
    fprintf(out, "    static unsigned char tape[%d];\n", TAPE_SIZE);
    fprintf(out, "    unsigned char *p;\n");
    fprintf(out, "    int ch;\n\n");
    fprintf(out, "    p = tape;\n");
    fprintf(out, "    ch = 0;\n");
    fprintf(out, "    (void)ch;\n\n");

    for (i = 0; i < ops.len; i++) {
        struct Op op;
        op = ops.data[i];
        switch (op.type) {
            case '+':
                if (op.val == 1) fprintf(out, "    ++*p;\n");
                else if (op.val == -1) fprintf(out, "    --*p;\n");
                else if (op.val > 0) fprintf(out, "    *p += %d;\n", op.val);
                else fprintf(out, "    *p -= %d;\n", -op.val);
                break;
            case '>':
                if (op.val == 1) fprintf(out, "    ++p;\n");
                else if (op.val == -1) fprintf(out, "    --p;\n");
                else if (op.val > 0) fprintf(out, "    p += %d;\n", op.val);
                else fprintf(out, "    p -= %d;\n", -op.val);
                break;
            case '0':
                fprintf(out, "    *p = 0;\n");
                break;
            case '.':
                fprintf(out, "    putchar(*p);\n");
                break;
            case ',':
                fprintf(out, "    ch = getchar();\n");
                fprintf(out, "    if (ch != EOF) { *p = (unsigned char)ch; }\n");
                break;
            case '[':
                fprintf(out, "L_s%d:\n    if (!*p) { goto L_e%d; }\n", op.val, op.val);
                break;
            case ']':
                fprintf(out, "    if (*p) { goto L_s%d; }\nL_e%d:\n", op.val, op.val);
                break;
            default:
                break;
        }
    }

    fprintf(out, "\n    return 0;\n}\n");
    free(ops.data);
    free(stack.data);
    return 0;

oom:
    fprintf(stderr, "bfc: out of memory\n");
fail:
    free(ops.data);
    free(stack.data);
    return 1;
}

static int tool_exists(const char *cmd) {
    char buf[512];
#if defined(_WIN32)
    if (strlen(cmd) + 32 >= sizeof(buf)) return 0;
    sprintf(buf, "where %s >NUL 2>NUL", cmd);
#else
    if (strlen(cmd) + 32 >= sizeof(buf)) return 0;
    sprintf(buf, "command -v %s >/dev/null 2>&1", cmd);
#endif
    return system(buf) == 0;
}

static const char *detect_compiler(void) {
    static const char *candidates[] = {
        "cc",
        "clang",
        "gcc",
        "zig",
        "tcc",
        NULL
    };
    int i;

    for (i = 0; candidates[i] != NULL; i++) {
        if (tool_exists(candidates[i])) {
            return candidates[i];
        }
    }
    return NULL;
}

static void make_temp_c_path(char *buf, size_t cap) {
    const char *dir;
    long pid;

#if defined(_WIN32)
    dir = getenv("TEMP");
    if (dir == NULL) dir = getenv("TMP");
    if (dir == NULL) dir = ".";
    pid = (long)_getpid();
#else
    dir = getenv("TMPDIR");
    if (dir == NULL) dir = "/tmp";
    pid = (long)getpid();
#endif
    sprintf(buf, "%s%cbfc_%ld.c", dir, PATH_SEP, pid);
    if (strlen(buf) >= cap) {
        buf[cap - 1] = '\0';
    }
}

int main(int argc, char **argv) {
    const char *input_path;
    const char *output_path;
    const char *cc;
    char tmp_c[512];
    char cmd[2048];
    FILE *in;
    FILE *out;
    int emit_c_only;
    int i;
    int rc;

    input_path = NULL;
    output_path = NULL;
    emit_c_only = 0;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-o") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "bfc: missing argument after -o\n");
                return 1;
            }
            output_path = argv[++i];
        } else if (strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "--emit-c") == 0) {
            emit_c_only = 1;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "bfc: unknown option '%s'\n", argv[i]);
            return 1;
        } else if (input_path == NULL) {
            input_path = argv[i];
        } else {
            fprintf(stderr, "bfc: unexpected argument '%s'\n", argv[i]);
            return 1;
        }
    }

    if (input_path == NULL) {
        fprintf(stderr, "usage: bfc <input.bf> [-o output] [-c|--emit-c]\n");
        return 1;
    }

    if (output_path == NULL) {
        output_path = emit_c_only ? "-" : DEFAULT_OUT;
    }

    in = fopen(input_path, "r");
    if (in == NULL) {
        fprintf(stderr, "bfc: cannot open input file '%s'\n", input_path);
        return 1;
    }

    if (emit_c_only) {
        if (strcmp(output_path, "-") == 0) {
            out = stdout;
        } else {
            out = fopen(output_path, "w");
            if (out == NULL) {
                fprintf(stderr, "bfc: cannot open output file '%s'\n", output_path);
                fclose(in);
                return 1;
            }
        }
        rc = compile_to_c(in, out);
        fclose(in);
        if (out != stdout) fclose(out);
        return rc;
    }

    cc = detect_compiler();
    if (cc == NULL) {
        fprintf(stderr, "bfc: no C compiler found\n");
        fclose(in);
        return 1;
    }

    make_temp_c_path(tmp_c, sizeof(tmp_c));
    out = fopen(tmp_c, "w");
    if (out == NULL) {
        fprintf(stderr, "bfc: cannot create temp file '%s'\n", tmp_c);
        fclose(in);
        return 1;
    }

    rc = compile_to_c(in, out);
    fclose(in);
    fclose(out);
    if (rc != 0) {
        remove(tmp_c);
        return rc;
    }

    if (strcmp(cc, "tcc") == 0) {
        sprintf(cmd, "tcc \"%s\" -o \"%s\"", tmp_c, output_path);
    } else if (strcmp(cc, "zig") == 0) {
        sprintf(cmd, "zig cc -std=c89 -O2 \"%s\" -o \"%s\"", tmp_c, output_path);
    } else {
        sprintf(cmd, "%s -std=c89 -O2 \"%s\" -o \"%s\"", cc, tmp_c, output_path);
    }

    rc = system(cmd);
    remove(tmp_c);
    if (rc != 0) {
        fprintf(stderr, "bfc: compilation failed via %s\n", cc);
        return 1;
    }
    return 0;
}
