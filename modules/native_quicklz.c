/* QuickLZ 1.5 decoder based on https://github.com/ReSpeak/quicklz
 * Copyright (c) 2015 Sebastian Neubauer
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#include "native_quicklz.h"
#include <stdint.h>
#include <string.h>

static uint32_t q_u32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static bool q_header(const uint8_t *p, size_t n, size_t *hs, size_t *out)
{
    size_t packed;
    unsigned level;
    if (!p || n < 3)
        return false;
    level = (p[0] >> 2) & 3;
    if ((level != 1 && level != 3) || (p[0] & 0xb0))
        return false;
    *hs = (p[0] & 2) ? 9 : 3;
    if (n < *hs)
        return false;
    packed = *hs == 9 ? q_u32(p + 1) : p[1];
    *out = *hs == 9 ? q_u32(p + 5) : p[2];
    return packed == n && packed >= *hs;
}
bool xscan_quicklz_size(const void *src, size_t n, size_t *out)
{
    size_t hs;
    if (!out)
        return false;
    *out = 0;
    return q_header((const uint8_t *)src, n, &hs, out);
}
bool xscan_quicklz_decompress(const void *src, size_t n, void *dst, size_t cap, size_t *written)
{
    const uint8_t *p = src;
    uint8_t *d = dst;
    size_t hs, total, pos, len = 0, next_hash = 0, hash[4096], i;
    uint32_t control = 1;
    unsigned level;
    if (written)
        *written = 0;
    if (!written || !dst || !q_header(p, n, &hs, &total) || total > cap)
        return false;
    if (!(p[0] & 1))
    {
        if (n - hs != total)
            return false;
        memcpy(d, p + hs, total);
        *written = total;
        return true;
    }
    for (i = 0; i < 4096; i++)
        hash[i] = SIZE_MAX;
    level = (p[0] >> 2) & 3;
    pos = hs;
    while (len < total)
    {
        uint32_t x;
        size_t offset, match, start, end;
        if (control == 1)
        {
            if (n - pos < 4)
                return false;
            control = q_u32(p + pos);
            pos += 4;
            if (control == 0)
                return false;
        }
        if ((control & 1) && len < (total > 10 ? total - 10 : 0))
        {
            control >>= 1;
            if (pos >= n)
                return false;
            x = p[pos++];
            if (level == 1)
            {
                size_t h;
                if (pos >= n)
                    return false;
                h = (x >> 4) | ((size_t)p[pos++] << 4);
                match = x & 15;
                if (match)
                    match += 2;
                else
                {
                    if (pos >= n)
                        return false;
                    match = p[pos++];
                }
                if (match < 3 || hash[h] == SIZE_MAX)
                    return false;
                start = hash[h];
            }
            else
            {
                if ((x & 3) == 0)
                {
                    match = 3;
                    offset = x >> 2;
                }
                else if ((x & 3) == 1)
                {
                    if (pos >= n)
                        return false;
                    match = 3;
                    offset = (x >> 2) | ((size_t)p[pos++] << 6);
                }
                else if ((x & 3) == 2)
                {
                    if (pos >= n)
                        return false;
                    match = 3 + ((x >> 2) & 15);
                    offset = (x >> 6) | ((size_t)p[pos++] << 2);
                }
                else if ((x & 127) == 3)
                {
                    uint32_t b;
                    if (n - pos < 3)
                        return false;
                    b = p[pos++];
                    match = 3 + (x >> 7) + ((b & 127) << 1);
                    offset = (b >> 7) | ((size_t)p[pos] << 1) | ((size_t)p[pos + 1] << 9);
                    pos += 2;
                }
                else
                {
                    if (n - pos < 2)
                        return false;
                    match = 2 + ((x >> 2) & 31);
                    offset = (x >> 7) | ((size_t)p[pos] << 1) | ((size_t)p[pos + 1] << 9);
                    pos += 2;
                }
                if (!offset || offset > len)
                    return false;
                start = len - offset;
            }
            if (start >= len || match > total - len)
                return false;
            for (i = 0; i < match; i++)
                d[len + i] = d[start + i];
            len += match;
            if (level == 1)
            {
                end = len + 1 - match;
                while (next_hash < end)
                {
                    uint32_t v;
                    if (next_hash + 3 > len)
                        return false;
                    v = (uint32_t)d[next_hash] | (uint32_t)d[next_hash + 1] << 8 | (uint32_t)d[next_hash + 2] << 16;
                    hash[((v >> 12) ^ v) & 4095] = next_hash;
                    next_hash++;
                }
                next_hash = len;
            }
        }
        else
        {
            if (pos >= n)
                return false;
            d[len++] = p[pos++];
            control >>= 1;
            if (level == 1 && len > 2)
            {
                end = len - 2;
                while (next_hash < end)
                {
                    uint32_t v = (uint32_t)d[next_hash] | (uint32_t)d[next_hash + 1] << 8 | (uint32_t)d[next_hash + 2] << 16;
                    hash[((v >> 12) ^ v) & 4095] = next_hash;
                    next_hash++;
                }
            }
        }
    }
    *written = len;
    return true;
}
