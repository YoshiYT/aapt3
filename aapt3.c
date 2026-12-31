#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>

#define MAGIC_X 0x584C4E4B
#define MAGIC_M 0x4D4C4E4B
#define MAGIC_L 0x4C4C4E4B

enum {
    OP_TAG_OPEN  = 0x01,
    OP_TAG_SELF  = 0x02,
    OP_TAG_CLOSE = 0x03,
    OP_TEXT      = 0x04,
    OP_RAW       = 0x05
};

typedef struct {
    uint8_t *data;
    size_t size;
    size_t cap;
} ByteBuf;

typedef struct {
    ByteBuf blob;
    uint32_t *offsets;
    uint32_t count;
    uint32_t cap;
} StringPool;

typedef struct {
    char name[256];
    uint32_t crc;
    uint32_t size;
    uint32_t local_offset;
} ZipEntry;

typedef struct {
    FILE *fp;
    ZipEntry *entries;
    uint16_t count;
    uint16_t cap;
} ApkWriter;

static void buf_init(ByteBuf *b) {
    b->data = NULL; b->size = 0; b->cap = 0;
}

static void buf_append(ByteBuf *b, const void *src, size_t len) {
    if (b->size + len > b->cap) {
        size_t new_cap = b->cap ? b->cap * 2 : 512;
        while (new_cap < b->size + len) new_cap *= 2;
        b->data = realloc(b->data, new_cap);
        b->cap = new_cap;
    }
    memcpy(b->data + b->size, src, len);
    b->size += len;
}

static void buf_u8(ByteBuf *b, uint8_t v)   { buf_append(b, &v, 1); }
static void buf_u16(ByteBuf *b, uint16_t v) { buf_append(b, &v, 2); }
static void buf_u32(ByteBuf *b, uint32_t v) { buf_append(b, &v, 4); }

static void pool_init(StringPool *p) {
    buf_init(&p->blob); p->offsets = NULL; p->count = 0; p->cap = 0;
}

static uint32_t pool_add(StringPool *p, const char *str, size_t len) {
    for (uint32_t i = 0; i < p->count; i++) {
        const char *ex = (const char *)(p->blob.data + p->offsets[i]);
        if (strlen(ex) == len && memcmp(ex, str, len) == 0) return i;
    }
    if (p->count == p->cap) {
        p->cap = p->cap ? p->cap * 2 : 64;
        p->offsets = realloc(p->offsets, p->cap * sizeof(uint32_t));
    }
    p->offsets[p->count] = (uint32_t)p->blob.size;
    buf_append(&p->blob, str, len);
    buf_u8(&p->blob, 0);
    return p->count++;
}

static const char *pool_get(const StringPool *p, uint32_t idx) {
    return (const char *)(p->blob.data + p->offsets[idx]);
}

static void pool_free(StringPool *p) {
    free(p->blob.data);
    free(p->offsets);
}

static void make_dir_p(const char *path) {
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
}

static int write_pool_file(const char *path, uint32_t magic, uint32_t link_id, const StringPool *p) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    uint32_t blob_size = (uint32_t)p->blob.size;
    fwrite(&magic, 4, 1, f);
    fwrite(&link_id, 4, 1, f);
    fwrite(&p->count, 4, 1, f);
    fwrite(&blob_size, 4, 1, f);
    if (p->count > 0) fwrite(p->offsets, 4, p->count, f);
    if (blob_size > 0) fwrite(p->blob.data, 1, blob_size, f);
    fclose(f);
    return 0;
}

static void parse_xml_to_streams(const char *xml, ByteBuf *x_buf, StringPool *m_pool, StringPool *l_pool) {
    const char *p = xml;
    while (*p) {
        if (*p == '<') {
            if (strncmp(p, "<!--", 4) == 0) {
                const char *end = strstr(p + 4, "-->");
                size_t len = end ? (size_t)(end + 3 - p) : strlen(p);
                buf_u8(x_buf, OP_RAW);
                buf_u32(x_buf, pool_add(l_pool, p, len));
                p += len;
            } else if (p[1] == '?' || p[1] == '!') {
                const char *end = strchr(p + 2, '>');
                size_t len = end ? (size_t)(end + 1 - p) : strlen(p);
                buf_u8(x_buf, OP_RAW);
                buf_u32(x_buf, pool_add(l_pool, p, len));
                p += len;
            } else if (p[1] == '/') {
                p += 2;
                while (isspace((unsigned char)*p)) p++;
                const char *start = p;
                while (*p && *p != '>' && !isspace((unsigned char)*p)) p++;
                buf_u8(x_buf, OP_TAG_CLOSE);
                buf_u32(x_buf, pool_add(m_pool, start, (size_t)(p - start)));
                const char *end = strchr(p, '>');
                p = end ? end + 1 : p + strlen(p);
            } else {
                p++;
                while (isspace((unsigned char)*p)) p++;
                const char *name_start = p;
                while (*p && !isspace((unsigned char)*p) && *p != '>' && *p != '/') p++;
                uint32_t name_idx = pool_add(m_pool, name_start, (size_t)(p - name_start));

                uint32_t attr_k[128], attr_v[128];
                uint16_t attr_cnt = 0;
                int self_close = 0;

                while (*p) {
                    while (isspace((unsigned char)*p)) p++;
                    if (*p == '/' && p[1] == '>') { self_close = 1; p += 2; break; }
                    if (*p == '>') { p++; break; }

                    const char *k_start = p;
                    while (*p && *p != '=' && !isspace((unsigned char)*p) && *p != '>') p++;
                    size_t k_len = (size_t)(p - k_start);
                    while (isspace((unsigned char)*p)) p++;

                    if (*p == '=') {
                        p++;
                        while (isspace((unsigned char)*p)) p++;
                        char quote = (*p == '"' || *p == '\'') ? *p++ : 0;
                        const char *v_start = p;
                        if (quote) while (*p && *p != quote) p++;
                        else while (*p && !isspace((unsigned char)*p) && *p != '>') p++;
                        size_t v_len = (size_t)(p - v_start);
                        if (quote && *p == quote) p++;

                        if (attr_cnt < 128) {
                            attr_k[attr_cnt] = pool_add(m_pool, k_start, k_len);
                            attr_v[attr_cnt] = pool_add(m_pool, v_start, v_len);
                            attr_cnt++;
                        }
                    } else if (*p) p++;
                }

                buf_u8(x_buf, self_close ? OP_TAG_SELF : OP_TAG_OPEN);
                buf_u32(x_buf, name_idx);
                buf_u16(x_buf, attr_cnt);
                for (uint16_t i = 0; i < attr_cnt; i++) {
                    buf_u32(x_buf, attr_k[i]);
                    buf_u32(x_buf, attr_v[i]);
                }
            }
        } else {
            const char *t_start = p;
            while (*p && *p != '<') p++;
            size_t t_len = (size_t)(p - t_start);
            int only_ws = 1;
            for (size_t i = 0; i < t_len; i++) {
                if (!isspace((unsigned char)t_start[i])) { only_ws = 0; break; }
            }
            if (!only_ws && t_len > 0) {
                buf_u8(x_buf, OP_TEXT);
                buf_u32(x_buf, pool_add(l_pool, t_start, t_len));
            }
        }
    }
}

static uint32_t android_attr_res_id(const char *attr_name) {
    if (strcmp(attr_name, "theme") == 0) return 0x01010000;
    if (strcmp(attr_name, "label") == 0) return 0x01010001;
    if (strcmp(attr_name, "icon") == 0) return 0x01010002;
    if (strcmp(attr_name, "name") == 0) return 0x01010003;
    if (strcmp(attr_name, "exported") == 0) return 0x01010010;
    if (strcmp(attr_name, "value") == 0) return 0x01010024;
    if (strcmp(attr_name, "id") == 0) return 0x010100d0;
    if (strcmp(attr_name, "orientation") == 0) return 0x010100c4;
    if (strcmp(attr_name, "gravity") == 0) return 0x010100af;
    if (strcmp(attr_name, "layout_width") == 0) return 0x010100f4;
    if (strcmp(attr_name, "layout_height") == 0) return 0x010100f5;
    if (strcmp(attr_name, "textSize") == 0) return 0x01010095;
    if (strcmp(attr_name, "text") == 0) return 0x0101014f;
    if (strcmp(attr_name, "minSdkVersion") == 0) return 0x0101020c;
    if (strcmp(attr_name, "versionCode") == 0) return 0x0101021b;
    if (strcmp(attr_name, "versionName") == 0) return 0x0101021c;
    if (strcmp(attr_name, "targetSdkVersion") == 0) return 0x01010270;
    if (strcmp(attr_name, "hasCode") == 0) return 0x01010272;
    return 0;
}

static void build_axml_string_pool(ByteBuf *out, const StringPool *sp) {
    ByteBuf str_data;
    buf_init(&str_data);
    uint32_t *utf8_offs = sp->count ? malloc(sp->count * sizeof(uint32_t)) : NULL;

    for (uint32_t i = 0; i < sp->count; i++) {
        utf8_offs[i] = (uint32_t)str_data.size;
        const char *s = pool_get(sp, i);
        size_t len = strlen(s);
        uint8_t u16_len = (len < 128) ? (uint8_t)len : 127;
        uint8_t u8_len  = (len < 128) ? (uint8_t)len : 127;
        buf_u8(&str_data, u16_len);
        buf_u8(&str_data, u8_len);
        buf_append(&str_data, s, u8_len);
        buf_u8(&str_data, 0);
    }
    while (str_data.size % 4 != 0) buf_u8(&str_data, 0);

    uint32_t hdr_size = 28;
    uint32_t strings_start = hdr_size + sp->count * 4;
    uint32_t chunk_size = strings_start + (uint32_t)str_data.size;

    buf_u16(out, 0x0001);
    buf_u16(out, (uint16_t)hdr_size);
    buf_u32(out, chunk_size);
    buf_u32(out, sp->count);
    buf_u32(out, 0);
    buf_u32(out, 0x00000100);
    buf_u32(out, strings_start);
    buf_u32(out, 0);

    if (sp->count > 0) buf_append(out, utf8_offs, sp->count * 4);
    if (str_data.size > 0) buf_append(out, str_data.data, str_data.size);

    free(utf8_offs);
    free(str_data.data);
}

typedef struct {
    const char *k_str;
    const char *v_str;
    uint32_t res_id;
    int is_android;
} XmlAttrItem;

static int cmp_attr_item(const void *a, const void *b) {
    const XmlAttrItem *x = (const XmlAttrItem *)a;
    const XmlAttrItem *y = (const XmlAttrItem *)b;
    if (x->is_android != y->is_android) return y->is_android - x->is_android;
    if (x->res_id != y->res_id) return (x->res_id < y->res_id) ? -1 : 1;
    return strcmp(x->k_str, y->k_str);
}

static void compile_xml_to_axml(const char *xml, ByteBuf *axml_out) {
    ByteBuf x_buf;
    StringPool m_pool, l_pool;
    buf_init(&x_buf);
    pool_init(&m_pool);
    pool_init(&l_pool);
    parse_xml_to_streams(xml, &x_buf, &m_pool, &l_pool);

    /* Собираем и сортируем все уникальные android:* атрибуты по res_id */
    typedef struct { const char *name; uint32_t rid; } ResMapEntry;
    ResMapEntry rmap[128];
    uint32_t rmap_cnt = 0;

    for (uint32_t i = 0; i < m_pool.count; i++) {
        const char *s = pool_get(&m_pool, i);
        if (strncmp(s, "android:", 8) == 0) {
            uint32_t rid = android_attr_res_id(s + 8);
            if (rid != 0) {
                int exists = 0;
                for (uint32_t j = 0; j < rmap_cnt; j++) {
                    if (rmap[j].rid == rid) { exists = 1; break; }
                }
                if (!exists && rmap_cnt < 128) {
                    rmap[rmap_cnt].name = s + 8;
                    rmap[rmap_cnt].rid = rid;
                    rmap_cnt++;
                }
            }
        }
    }
    for (uint32_t i = 0; i < rmap_cnt; i++) {
        for (uint32_t j = i + 1; j < rmap_cnt; j++) {
            if (rmap[j].rid < rmap[i].rid) {
                ResMapEntry tmp = rmap[i]; rmap[i] = rmap[j]; rmap[j] = tmp;
            }
        }
    }

    StringPool axml_sp;
    pool_init(&axml_sp);
    uint32_t res_ids[128];
    for (uint32_t i = 0; i < rmap_cnt; i++) {
        pool_add(&axml_sp, rmap[i].name, strlen(rmap[i].name));
        res_ids[i] = rmap[i].rid;
    }

    const char *uri = "http:" "//schemas." "android." "com/apk/res/android";
    uint32_t idx_prefix = pool_add(&axml_sp, "android", 7);
    uint32_t idx_uri    = pool_add(&axml_sp, uri, strlen(uri));

    ByteBuf body;
    buf_init(&body);

    buf_u16(&body, 0x0100); buf_u16(&body, 16); buf_u32(&body, 24);
    buf_u32(&body, 1); buf_u32(&body, 0xFFFFFFFF);
    buf_u32(&body, idx_prefix); buf_u32(&body, idx_uri);

    size_t pos = 0;
    uint32_t line = 2;
    while (pos < x_buf.size) {
        uint8_t op = x_buf.data[pos++];
        if (op == OP_TAG_OPEN || op == OP_TAG_SELF) {
            uint32_t name_idx; uint16_t attr_cnt;
            memcpy(&name_idx, x_buf.data + pos, 4); pos += 4;
            memcpy(&attr_cnt, x_buf.data + pos, 2); pos += 2;

            const char *tag_name = pool_get(&m_pool, name_idx);
            uint32_t ax_tag = pool_add(&axml_sp, tag_name, strlen(tag_name));

            XmlAttrItem items[128];
            uint16_t real_attrs = 0;
            for (uint16_t i = 0; i < attr_cnt; i++) {
                uint32_t k_i, v_i;
                memcpy(&k_i, x_buf.data + pos, 4); pos += 4;
                memcpy(&v_i, x_buf.data + pos, 4); pos += 4;
                const char *k_str = pool_get(&m_pool, k_i);
                const char *v_str = pool_get(&m_pool, v_i);
                if (strncmp(k_str, "xmlns:", 6) == 0) continue;

                items[real_attrs].k_str = k_str;
                items[real_attrs].v_str = v_str;
                if (strncmp(k_str, "android:", 8) == 0) {
                    items[real_attrs].is_android = 1;
                    items[real_attrs].res_id = android_attr_res_id(k_str + 8);
                } else {
                    items[real_attrs].is_android = 0;
                    items[real_attrs].res_id = 0xFFFFFFFF;
                }
                real_attrs++;
            }

            if (real_attrs > 1) {
                qsort(items, real_attrs, sizeof(XmlAttrItem), cmp_attr_item);
            }

            uint32_t chunk_sz = 36 + real_attrs * 20;
            buf_u16(&body, 0x0102); buf_u16(&body, 16); buf_u32(&body, chunk_sz);
            buf_u32(&body, line++); buf_u32(&body, 0xFFFFFFFF);
            buf_u32(&body, 0xFFFFFFFF); buf_u32(&body, ax_tag);
            buf_u16(&body, 20); buf_u16(&body, 20); buf_u16(&body, real_attrs);
            buf_u16(&body, 0); buf_u16(&body, 0); buf_u16(&body, 0);

            for (uint16_t i = 0; i < real_attrs; i++) {
                const char *k_str = items[i].k_str;
                const char *v_str = items[i].v_str;
                uint32_t a_ns = items[i].is_android ? idx_uri : 0xFFFFFFFF;
                const char *pure_k = items[i].is_android ? (k_str + 8) : k_str;

                uint32_t ax_k = pool_add(&axml_sp, pure_k, strlen(pure_k));
                uint32_t ax_v = pool_add(&axml_sp, v_str, strlen(v_str));

                uint8_t val_type = 0x03;
                uint32_t val_data = ax_v;
                uint32_t raw_str = ax_v;

                if (strcmp(v_str, "true") == 0) {
                    val_type = 0x12; val_data = 0xFFFFFFFF; raw_str = 0xFFFFFFFF;
                } else if (strcmp(v_str, "false") == 0) {
                    val_type = 0x12; val_data = 0x00000000; raw_str = 0xFFFFFFFF;
                } else if (v_str[0] != 0) {
                    char *endp = NULL;
                    long num = strtol(v_str, &endp, 10);
                    if (*endp == 0) {
                        val_type = 0x10; val_data = (uint32_t)num; raw_str = 0xFFFFFFFF;
                    }
                }

                buf_u32(&body, a_ns); buf_u32(&body, ax_k); buf_u32(&body, raw_str);
                buf_u16(&body, 8); buf_u8(&body, 0); buf_u8(&body, val_type);
                buf_u32(&body, val_data);
            }

            if (op == OP_TAG_SELF) {
                buf_u16(&body, 0x0103); buf_u16(&body, 16); buf_u32(&body, 24);
                buf_u32(&body, line++); buf_u32(&body, 0xFFFFFFFF);
                buf_u32(&body, 0xFFFFFFFF); buf_u32(&body, ax_tag);
            }
        } else if (op == OP_TAG_CLOSE) {
            uint32_t name_idx;
            memcpy(&name_idx, x_buf.data + pos, 4); pos += 4;
            const char *tag_name = pool_get(&m_pool, name_idx);
            uint32_t ax_tag = pool_add(&axml_sp, tag_name, strlen(tag_name));

            buf_u16(&body, 0x0103); buf_u16(&body, 16); buf_u32(&body, 24);
            buf_u32(&body, line++); buf_u32(&body, 0xFFFFFFFF);
            buf_u32(&body, 0xFFFFFFFF); buf_u32(&body, ax_tag);
        } else if (op == OP_TEXT || op == OP_RAW) {
            pos += 4;
        }
    }

    buf_u16(&body, 0x0101); buf_u16(&body, 16); buf_u32(&body, 24);
    buf_u32(&body, line++); buf_u32(&body, 0xFFFFFFFF);
    buf_u32(&body, idx_prefix); buf_u32(&body, idx_uri);

    ByteBuf sp_chunk;
    buf_init(&sp_chunk);
    build_axml_string_pool(&sp_chunk, &axml_sp);

    uint32_t rmap_size = 8 + rmap_cnt * 4;
    uint32_t total_size = 8 + (uint32_t)sp_chunk.size + rmap_size + (uint32_t)body.size;

    buf_u16(axml_out, 0x0003); buf_u16(axml_out, 8); buf_u32(axml_out, total_size);
    buf_append(axml_out, sp_chunk.data, sp_chunk.size);

    buf_u16(axml_out, 0x0180); buf_u16(axml_out, 8); buf_u32(axml_out, rmap_size);
    if (rmap_cnt > 0) buf_append(axml_out, res_ids, rmap_cnt * 4);

    buf_append(axml_out, body.data, body.size);

    free(sp_chunk.data); free(body.data); free(x_buf.data);
    pool_free(&m_pool); pool_free(&l_pool); pool_free(&axml_sp);
}

static void build_valid_arsc(ByteBuf *arsc_out, const char *pkg_name) {
    StringPool global_sp, type_sp, key_sp;
    pool_init(&global_sp); pool_init(&type_sp); pool_init(&key_sp);

    uint32_t val_idx = pool_add(&global_sp, "App", 3);
    pool_add(&type_sp, "string", 6);
    uint32_t key_idx = pool_add(&key_sp, "app_name", 8);

    ByteBuf g_sp_buf, t_sp_buf, k_sp_buf;
    buf_init(&g_sp_buf); buf_init(&t_sp_buf); buf_init(&k_sp_buf);
    build_axml_string_pool(&g_sp_buf, &global_sp);
    build_axml_string_pool(&t_sp_buf, &type_sp);
    build_axml_string_pool(&k_sp_buf, &key_sp);

    ByteBuf spec_buf;
    buf_init(&spec_buf);
    buf_u16(&spec_buf, 0x0202); buf_u16(&spec_buf, 16); buf_u32(&spec_buf, 20);
    buf_u8(&spec_buf, 1); buf_u8(&spec_buf, 0); buf_u16(&spec_buf, 0);
    buf_u32(&spec_buf, 1); buf_u32(&spec_buf, 0);

    ByteBuf type_buf;
    buf_init(&type_buf);
    uint32_t t_hdr_sz = 84;
    uint32_t entries_start = t_hdr_sz + 4;
    uint32_t t_chunk_sz = entries_start + 16;

    buf_u16(&type_buf, 0x0201); buf_u16(&type_buf, (uint16_t)t_hdr_sz); buf_u32(&type_buf, t_chunk_sz);
    buf_u8(&type_buf, 1); buf_u8(&type_buf, 0); buf_u16(&type_buf, 0);
    buf_u32(&type_buf, 1); buf_u32(&type_buf, entries_start);

    uint8_t cfg[64] = {0};
    cfg[0] = 64;
    buf_append(&type_buf, cfg, 64);

    buf_u32(&type_buf, 0);
    buf_u16(&type_buf, 8); buf_u16(&type_buf, 0); buf_u32(&type_buf, key_idx);
    buf_u16(&type_buf, 8); buf_u8(&type_buf, 0); buf_u8(&type_buf, 0x03);
    buf_u32(&type_buf, val_idx);

    uint32_t pkg_hdr_sz = 288;
    uint32_t type_strings_off = pkg_hdr_sz;
    uint32_t key_strings_off = type_strings_off + (uint32_t)t_sp_buf.size;
    uint32_t pkg_chunk_sz = key_strings_off + (uint32_t)k_sp_buf.size +
                            (uint32_t)spec_buf.size + (uint32_t)type_buf.size;

    ByteBuf pkg_buf;
    buf_init(&pkg_buf);
    buf_u16(&pkg_buf, 0x0200); buf_u16(&pkg_buf, (uint16_t)pkg_hdr_sz); buf_u32(&pkg_buf, pkg_chunk_sz);
    buf_u32(&pkg_buf, 0x7f);

    uint16_t pkg_u16[128] = {0};
    for (size_t i = 0; pkg_name[i] && i < 127; i++) pkg_u16[i] = (uint8_t)pkg_name[i];
    buf_append(&pkg_buf, pkg_u16, 256);

    buf_u32(&pkg_buf, type_strings_off); buf_u32(&pkg_buf, 1);
    buf_u32(&pkg_buf, key_strings_off);  buf_u32(&pkg_buf, 1);
    buf_u32(&pkg_buf, 0);

    buf_append(&pkg_buf, t_sp_buf.data, t_sp_buf.size);
    buf_append(&pkg_buf, k_sp_buf.data, k_sp_buf.size);
    buf_append(&pkg_buf, spec_buf.data, spec_buf.size);
    buf_append(&pkg_buf, type_buf.data, type_buf.size);

    uint32_t table_sz = 12 + (uint32_t)g_sp_buf.size + (uint32_t)pkg_buf.size;
    buf_u16(arsc_out, 0x0002); buf_u16(arsc_out, 12); buf_u32(arsc_out, table_sz); buf_u32(arsc_out, 1);
    buf_append(arsc_out, g_sp_buf.data, g_sp_buf.size);
    buf_append(arsc_out, pkg_buf.data, pkg_buf.size);

    free(g_sp_buf.data); free(t_sp_buf.data); free(k_sp_buf.data);
    free(spec_buf.data); free(type_buf.data); free(pkg_buf.data);
    pool_free(&global_sp); pool_free(&type_sp); pool_free(&key_sp);
}

static uint32_t crc32_compute(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFF;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int k = 0; k < 8; k++) crc = (crc >> 1) ^ (0xEDB88320 & (-(crc & 1)));
    }
    return ~crc;
}

static int apk_open(ApkWriter *aw, const char *path) {
    aw->fp = fopen(path, "wb");
    if (!aw->fp) return -1;
    aw->entries = NULL; aw->count = 0; aw->cap = 0;
    return 0;
}

static void apk_add_mem(ApkWriter *aw, const char *arc_name, const uint8_t *data, uint32_t size) {
    if (aw->count == aw->cap) {
        aw->cap = aw->cap ? aw->cap * 2 : 32;
        aw->entries = realloc(aw->entries, aw->cap * sizeof(ZipEntry));
    }
    ZipEntry *e = &aw->entries[aw->count++];
    snprintf(e->name, sizeof(e->name), "%s", arc_name);
    e->crc = crc32_compute(data, size);
    e->size = size;
    e->local_offset = (uint32_t)ftell(aw->fp);

    uint16_t name_len = (uint16_t)strlen(e->name);
    uint32_t sig = 0x04034B50;
    uint16_t ver = 20, flags = 0, method = 0, mtime = 0, mdate = 0x5621, extra = 0;

    fwrite(&sig, 4, 1, aw->fp); fwrite(&ver, 2, 1, aw->fp); fwrite(&flags, 2, 1, aw->fp);
    fwrite(&method, 2, 1, aw->fp); fwrite(&mtime, 2, 1, aw->fp); fwrite(&mdate, 2, 1, aw->fp);
    fwrite(&e->crc, 4, 1, aw->fp); fwrite(&e->size, 4, 1, aw->fp); fwrite(&e->size, 4, 1, aw->fp);
    fwrite(&name_len, 2, 1, aw->fp); fwrite(&extra, 2, 1, aw->fp);
    fwrite(e->name, 1, name_len, aw->fp);
    if (size > 0) fwrite(data, 1, size, aw->fp);
}

static void apk_add_file(ApkWriter *aw, const char *disk_path, const char *arc_name) {
    FILE *f = fopen(disk_path, "rb");
    if (!f) return;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = sz > 0 ? malloc((size_t)sz) : NULL;
    if (sz > 0) fread(buf, 1, (size_t)sz, f);
    fclose(f);
    apk_add_mem(aw, arc_name, buf, (uint32_t)sz);
    free(buf);
}

static void apk_add_dir_recursive(ApkWriter *aw, const char *disk_dir, const char *arc_prefix) {
    DIR *d = opendir(disk_dir);
    if (!d) return;
    struct dirent *ent;
    char dpath[512], apath[512];
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        snprintf(dpath, sizeof(dpath), "%s/%s", disk_dir, ent->d_name);
        snprintf(apath, sizeof(apath), "%s/%s", arc_prefix, ent->d_name);
        struct stat st;
        if (stat(dpath, &st) == 0) {
            if (S_ISDIR(st.st_mode)) apk_add_dir_recursive(aw, dpath, apath);
            else apk_add_file(aw, dpath, apath);
        }
    }
    closedir(d);
}

static void apk_close(ApkWriter *aw) {
    uint32_t cd_offset = (uint32_t)ftell(aw->fp);
    for (uint16_t i = 0; i < aw->count; i++) {
        ZipEntry *e = &aw->entries[i];
        uint16_t name_len = (uint16_t)strlen(e->name);
        uint32_t sig = 0x02014B50;
        uint16_t ver_made = 20, ver_ext = 20, flags = 0, method = 0;
        uint16_t mtime = 0, mdate = 0x5621, extra = 0, comm = 0, disk = 0, iattr = 0;
        uint32_t eattr = 0;

        fwrite(&sig, 4, 1, aw->fp); fwrite(&ver_made, 2, 1, aw->fp); fwrite(&ver_ext, 2, 1, aw->fp);
        fwrite(&flags, 2, 1, aw->fp); fwrite(&method, 2, 1, aw->fp); fwrite(&mtime, 2, 1, aw->fp);
        fwrite(&mdate, 2, 1, aw->fp); fwrite(&e->crc, 4, 1, aw->fp); fwrite(&e->size, 4, 1, aw->fp);
        fwrite(&e->size, 4, 1, aw->fp); fwrite(&name_len, 2, 1, aw->fp); fwrite(&extra, 2, 1, aw->fp);
        fwrite(&comm, 2, 1, aw->fp); fwrite(&disk, 2, 1, aw->fp); fwrite(&iattr, 2, 1, aw->fp);
        fwrite(&eattr, 4, 1, aw->fp); fwrite(&e->local_offset, 4, 1, aw->fp);
        fwrite(e->name, 1, name_len, aw->fp);
    }

    uint32_t cd_size = (uint32_t)ftell(aw->fp) - cd_offset;
    uint32_t eocd_sig = 0x06054B50;
    uint16_t zero16 = 0;
    fwrite(&eocd_sig, 4, 1, aw->fp); fwrite(&zero16, 2, 1, aw->fp); fwrite(&zero16, 2, 1, aw->fp);
    fwrite(&aw->count, 2, 1, aw->fp); fwrite(&aw->count, 2, 1, aw->fp);
    fwrite(&cd_size, 4, 1, aw->fp); fwrite(&cd_offset, 4, 1, aw->fp); fwrite(&zero16, 2, 1, aw->fp);

    fclose(aw->fp);
    free(aw->entries);
}

static char *read_text_file(const char *path, long *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc(sz + 1);
    fread(buf, 1, sz, f);
    buf[sz] = '\0';
    fclose(f);
    if (out_len) *out_len = sz;
    return buf;
}

static void process_res_xml(const char *xml_path, const char *rel_arc_path, ApkWriter *aw, const char *work_dir) {
    long fsize = 0;
    char *xml = read_text_file(xml_path, &fsize);
    if (!xml) return;

    ByteBuf axml;
    buf_init(&axml);
    compile_xml_to_axml(xml, &axml);
    apk_add_mem(aw, rel_arc_path, axml.data, (uint32_t)axml.size);
    free(axml.data);

    const char *slash = strrchr(xml_path, '/');
    const char *base = slash ? slash + 1 : xml_path;
    char xml_name[256];
    snprintf(xml_name, sizeof(xml_name), "%s", base);
    char *dot = strrchr(xml_name, '.');
    if (dot) *dot = '\0';

    char target_dir[512];
    snprintf(target_dir, sizeof(target_dir), "%s/xmlL/%s", work_dir, xml_name);
    make_dir_p(target_dir);

    ByteBuf x_buf;
    StringPool m_pool, l_pool;
    buf_init(&x_buf);
    pool_init(&m_pool);
    pool_init(&l_pool);
    parse_xml_to_streams(xml, &x_buf, &m_pool, &l_pool);

    uint32_t link_id = (uint32_t)time(NULL) ^ (uint32_t)fsize ^ (uint32_t)m_pool.count;
    char path_x[512], path_m[512], path_l[512];
    snprintf(path_x, sizeof(path_x), "%s/%s.x", target_dir, xml_name);
    snprintf(path_m, sizeof(path_m), "%s/%s.m", target_dir, xml_name);
    snprintf(path_l, sizeof(path_l), "%s/%s.l", target_dir, xml_name);

    FILE *fx = fopen(path_x, "wb");
    if (fx) {
        uint32_t magic_x = MAGIC_X, x_len = (uint32_t)x_buf.size;
        fwrite(&magic_x, 4, 1, fx);
        fwrite(&link_id, 4, 1, fx);
        fwrite(&x_len, 4, 1, fx);
        if (x_len > 0) fwrite(x_buf.data, 1, x_len, fx);
        fclose(fx);
    }
    write_pool_file(path_m, MAGIC_M, link_id, &m_pool);
    write_pool_file(path_l, MAGIC_L, link_id, &l_pool);

    printf("  [res] %s -> AXML + xmlL/%s/{.x,.m,.l}\n", rel_arc_path, xml_name);

    free(xml);
    free(x_buf.data);
    pool_free(&m_pool);
    pool_free(&l_pool);
}

static void scan_res_dir(const char *disk_dir, const char *arc_dir, ApkWriter *aw, const char *work_dir) {
    DIR *d = opendir(disk_dir);
    if (!d) return;
    struct dirent *ent;
    char dpath[512], apath[512];
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        snprintf(dpath, sizeof(dpath), "%s/%s", disk_dir, ent->d_name);
        snprintf(apath, sizeof(apath), "%s/%s", arc_dir, ent->d_name);
        struct stat st;
        if (stat(dpath, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                scan_res_dir(dpath, apath, aw, work_dir);
            } else {
                const char *ext = strrchr(ent->d_name, '.');
                if (ext && strcmp(ext, ".xml") == 0) {
                    process_res_xml(dpath, apath, aw, work_dir);
                } else {
                    apk_add_file(aw, dpath, apath);
                }
            }
        }
    }
    closedir(d);
}

static void generate_r_java(const char *gen_dir, const char *pkg, const char *work_dir) {
    char pkg_path[256], full_dir[512], r_file[512];
    snprintf(pkg_path, sizeof(pkg_path), "%s", pkg);
    for (size_t i = 0; pkg_path[i]; i++) if (pkg_path[i] == '.') pkg_path[i] = '/';

    snprintf(full_dir, sizeof(full_dir), "%s/%s", gen_dir, pkg_path);
    make_dir_p(full_dir);
    snprintf(r_file, sizeof(r_file), "%s/R.java", full_dir);

    FILE *f = fopen(r_file, "w");
    if (!f) return;

    fprintf(f, "package %s;\n\npublic final class R {\n"
               "    public static final class string {\n"
               "        public static final int app_name = 0x7f010000;\n"
               "    }\n"
               "    public static final class xmlL {\n", pkg);

    char xmll_dir[512];
    snprintf(xmll_dir, sizeof(xmll_dir), "%s/xmlL", work_dir);
    DIR *d = opendir(xmll_dir);
    uint32_t id = 0x7f020000;
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (ent->d_name[0] == '.') continue;
            fprintf(f, "        public static final int %s = 0x%08x;\n", ent->d_name, id++);
        }
        closedir(d);
    }
    fprintf(f, "    }\n}\n");
    fclose(f);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("aapt3 v2.0 (AXML + xmlL/<XML_NAME>/*.x+.m+.l + resources.arsc)\n");
        printf("Usage:\n");
        printf("  %s package -M <AndroidManifest.xml> -S <res_dir> -F <out.apk> [-J <gen_dir>] [-P <pkg>] [-D <classes.dex>] [-L <lib_dir>]\n", argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "package") == 0) {
        const char *manifest = "AndroidManifest.xml";
        const char *res_dir  = "res";
        const char *out_apk  = "out.apk";
        const char *gen_dir  = NULL;
        const char *pkg_name = "com.mittens.app";
        const char *dex_file = NULL;
        const char *lib_dir  = NULL;

        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "-M") == 0 && i + 1 < argc) manifest = argv[++i];
            else if (strcmp(argv[i], "-S") == 0 && i + 1 < argc) res_dir = argv[++i];
            else if (strcmp(argv[i], "-F") == 0 && i + 1 < argc) out_apk = argv[++i];
            else if (strcmp(argv[i], "-J") == 0 && i + 1 < argc) gen_dir = argv[++i];
            else if (strcmp(argv[i], "-P") == 0 && i + 1 < argc) pkg_name = argv[++i];
            else if (strcmp(argv[i], "-D") == 0 && i + 1 < argc) dex_file = argv[++i];
            else if (strcmp(argv[i], "-L") == 0 && i + 1 < argc) lib_dir = argv[++i];
        }

        const char *work_dir = "build/aapt3_work";
        make_dir_p(work_dir);

        ApkWriter aw;
        if (apk_open(&aw, out_apk) != 0) {
            perror("create apk");
            return 1;
        }

        char *m_xml = read_text_file(manifest, NULL);
        if (!m_xml) {
            fprintf(stderr, "Manifest not found: %s\n", manifest);
            return 1;
        }
        ByteBuf m_axml;
        buf_init(&m_axml);
        compile_xml_to_axml(m_xml, &m_axml);
        apk_add_mem(&aw, "AndroidManifest.xml", m_axml.data, (uint32_t)m_axml.size);
        printf("[aapt3] 1. %s -> binary AXML (%zu bytes, no xmlL)\n", manifest, m_axml.size);
        free(m_xml);
        free(m_axml.data);

        printf("[aapt3] 2. Processing %s -> AXML + xmlL/<XML_NAME>/*.x+.m+.l...\n", res_dir);
        scan_res_dir(res_dir, "res", &aw, work_dir);

        char xmll_disk[512];
        snprintf(xmll_disk, sizeof(xmll_disk), "%s/xmlL", work_dir);
        apk_add_dir_recursive(&aw, xmll_disk, "xmlL");

        ByteBuf arsc;
        buf_init(&arsc);
        build_valid_arsc(&arsc, pkg_name);
        apk_add_mem(&aw, "resources.arsc", arsc.data, (uint32_t)arsc.size);
        printf("[aapt3] 3. Generated resources.arsc (%zu bytes)\n", arsc.size);
        free(arsc.data);

        if (gen_dir) generate_r_java(gen_dir, pkg_name, work_dir);
        if (dex_file) apk_add_file(&aw, dex_file, "classes.dex");
        if (lib_dir)  apk_add_dir_recursive(&aw, lib_dir, "lib");

        apk_close(&aw);
        printf("[OK] Done! Packed %u entries into %s\n", aw.count, out_apk);
        return 0;
    }

    fprintf(stderr, "Unknown command: %s\n", argv[1]);
    return 1;
}
