#![forbid(unsafe_code)]
//! Pure-Rust ISO/IEC 18004 Grayscale Luminance QR Detector & Byte-Mode (`0100`) Decoder (Versions `1..=20`, Error Correction Levels `L` and `M...
use crate::qr_svg::EcLevel;
use crate::reed_solomon::rs_decode_in_place;
use crate::verified_kernels::{qr_matrix_size_for_version, valid_rs_params_kernel};
#[derive(Copy, Clone)] struct BlockSpec { ec_per_block: usize, g1_blocks: usize, g1_data: usize, g2_blocks: usize, g2_data: usize, }
impl BlockSpec {
    const fn total_blocks(self) -> usize { self.g1_blocks + self.g2_blocks }
    const fn total_data_codewords(self) -> usize { self.g1_blocks * self.g1_data + self.g2_blocks * self.g2_data }
    const fn total_codewords(self) -> usize { self.total_data_codewords() + self.total_blocks() * self.ec_per_block }
}
const EC_L_SPECS: [BlockSpec; 20] = [
    BlockSpec { ec_per_block: 7, g1_blocks: 1, g1_data: 19, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 10, g1_blocks: 1, g1_data: 34, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 15, g1_blocks: 1, g1_data: 55, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 20, g1_blocks: 1, g1_data: 80, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 26, g1_blocks: 1, g1_data: 108, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 18, g1_blocks: 2, g1_data: 68, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 20, g1_blocks: 2, g1_data: 78, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 24, g1_blocks: 2, g1_data: 97, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 30, g1_blocks: 2, g1_data: 116, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 18, g1_blocks: 2, g1_data: 68, g2_blocks: 2, g2_data: 69 },
    BlockSpec { ec_per_block: 20, g1_blocks: 4, g1_data: 81, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 24, g1_blocks: 2, g1_data: 92, g2_blocks: 2, g2_data: 93 },
    BlockSpec { ec_per_block: 26, g1_blocks: 4, g1_data: 107, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 30, g1_blocks: 3, g1_data: 115, g2_blocks: 1, g2_data: 116 },
    BlockSpec { ec_per_block: 22, g1_blocks: 5, g1_data: 87, g2_blocks: 1, g2_data: 88 },
    BlockSpec { ec_per_block: 24, g1_blocks: 5, g1_data: 98, g2_blocks: 1, g2_data: 99 },
    BlockSpec { ec_per_block: 28, g1_blocks: 1, g1_data: 107, g2_blocks: 5, g2_data: 108 },
    BlockSpec { ec_per_block: 30, g1_blocks: 5, g1_data: 120, g2_blocks: 1, g2_data: 121 },
    BlockSpec { ec_per_block: 28, g1_blocks: 3, g1_data: 113, g2_blocks: 4, g2_data: 114 },
    BlockSpec { ec_per_block: 28, g1_blocks: 3, g1_data: 107, g2_blocks: 5, g2_data: 108 },]; const EC_M_SPECS: [BlockSpec; 20] = [
    BlockSpec { ec_per_block: 10, g1_blocks: 1, g1_data: 16, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 16, g1_blocks: 1, g1_data: 28, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 26, g1_blocks: 1, g1_data: 44, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 18, g1_blocks: 2, g1_data: 32, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 24, g1_blocks: 2, g1_data: 43, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 16, g1_blocks: 4, g1_data: 27, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 18, g1_blocks: 4, g1_data: 31, g2_blocks: 0, g2_data: 0 },
    BlockSpec { ec_per_block: 22, g1_blocks: 2, g1_data: 38, g2_blocks: 2, g2_data: 39 },
    BlockSpec { ec_per_block: 22, g1_blocks: 3, g1_data: 36, g2_blocks: 2, g2_data: 37 },
    BlockSpec { ec_per_block: 26, g1_blocks: 4, g1_data: 43, g2_blocks: 1, g2_data: 44 },
    BlockSpec { ec_per_block: 30, g1_blocks: 1, g1_data: 50, g2_blocks: 4, g2_data: 51 },
    BlockSpec { ec_per_block: 22, g1_blocks: 6, g1_data: 36, g2_blocks: 2, g2_data: 37 },
    BlockSpec { ec_per_block: 22, g1_blocks: 8, g1_data: 37, g2_blocks: 1, g2_data: 38 },
    BlockSpec { ec_per_block: 24, g1_blocks: 4, g1_data: 40, g2_blocks: 5, g2_data: 41 },
    BlockSpec { ec_per_block: 24, g1_blocks: 5, g1_data: 41, g2_blocks: 5, g2_data: 42 },
    BlockSpec { ec_per_block: 28, g1_blocks: 7, g1_data: 45, g2_blocks: 3, g2_data: 46 },
    BlockSpec { ec_per_block: 28, g1_blocks: 10, g1_data: 46, g2_blocks: 1, g2_data: 47 },
    BlockSpec { ec_per_block: 26, g1_blocks: 9, g1_data: 43, g2_blocks: 4, g2_data: 44 },
    BlockSpec { ec_per_block: 26, g1_blocks: 3, g1_data: 44, g2_blocks: 11, g2_data: 45 },
    BlockSpec { ec_per_block: 26, g1_blocks: 3, g1_data: 41, g2_blocks: 13, g2_data: 42 },]; const ALIGNMENT_COORDS: [&[usize]; 20] = [&[], &[6, 18], &[6, 22],
    &[6, 26], &[6, 30], &[6, 34], &[6, 22, 38], &[6, 24, 42], &[6, 26, 46], &[6, 28, 50], &[6, 30, 54], &[6, 32, 58], &[6, 34, 62], &[6, 26, 46, 66],
    &[6, 26, 48, 70], &[6, 26, 50, 74], &[6, 30, 54, 78], &[6, 30, 56, 82], &[6, 30, 58, 86], &[6, 34, 62, 90],
];
fn block_spec(version: u8, ec: EcLevel) -> BlockSpec {
    let idx = (version - 1) as usize;
    match ec { EcLevel::L => EC_L_SPECS[idx], EcLevel::M => EC_M_SPECS[idx], }
}
struct BinaryImage { width: usize, height: usize, dark: Vec<bool>, }
impl BinaryImage {
    #[inline] fn get(&self, x: usize, y: usize) -> bool { self.dark[y * self.width + x] }
    #[inline] fn get_isize(&self, x: isize, y: isize) -> Option<bool> {
        if x >= 0 && y >= 0 && (x as usize) < self.width && (y as usize) < self.height {
            Some(self.dark[(y as usize) * self.width + (x as usize)])
        } else { None }
    }
    #[inline] fn sample_subpixel(&self, xf: f64, yf: f64) -> Option<bool> { let xi = xf.round() as isize; let yi = yf.round() as isize; self.get_isize(xi, yi) }
}
fn build_integral_image(y_plane: &[u8], width: usize, height: usize, row_stride: usize,) -> Vec<u64> {
    let w1 = width + 1;
    let mut sat = vec![0u64; w1 * (height + 1)];
    for y in 0..height {
        let row_src = &y_plane[(y * row_stride)..(y * row_stride + width)];
        let mut row_sum = 0u64;
        let cur_off = (y + 1) * w1;
        let prev_off = y * w1;
        for (x, &lum) in row_src.iter().enumerate() { row_sum += u64::from(lum); sat[cur_off + x + 1] = sat[prev_off + x + 1] + row_sum; }
    }
    sat
}
fn threshold_from_integral(y_plane: &[u8], sat: &[u64], width: usize, height: usize, row_stride: usize, window_s: usize,) -> BinaryImage {
    let w1 = width + 1;
    let half = (window_s / 2).max(4);
    let mut dark = vec![false; width * height];
    for y in 0..height {
        let y0 = y.saturating_sub(half);
        let y1 = (y + half + 1).min(height);
        let row_src = &y_plane[(y * row_stride)..(y * row_stride + width)];
        let row_dst = &mut dark[(y * width)..((y + 1) * width)];
        let sy0 = y0 * w1;
        let sy1 = y1 * w1;
        let dy = (y1 - y0) as u64;
        for x in 0..width {
            let x0 = x.saturating_sub(half);
            let x1 = (x + half + 1).min(width);
            let area = ((x1 - x0) as u64) * dy;
            let sum = sat[sy1 + x1] + sat[sy0 + x0] - sat[sy0 + x1] - sat[sy1 + x0];
            let lum = u64::from(row_src[x]);
            row_dst[x] = (lum * area * 100) < (sum * 88);
        }
    }
    if width >= 25 && height >= 25 {
        for _ in 0..2 {
            let prev = dark.clone();
            for y in 1..(height - 1) {
                let r_up = (y - 1) * width;
                let r_mid = y * width;
                let r_dn = (y + 1) * width;
                for x in 1..(width - 1) {
                    let center = prev[r_mid + x];
                    let dark_neighbors = u8::from(prev[r_up + x - 1])
                        + u8::from(prev[r_up + x])
                        + u8::from(prev[r_up + x + 1])
                        + u8::from(prev[r_mid + x - 1])
                        + u8::from(prev[r_mid + x + 1])
                        + u8::from(prev[r_dn + x - 1])
                        + u8::from(prev[r_dn + x])
                        + u8::from(prev[r_dn + x + 1]);
                    if center && dark_neighbors <= 1 { dark[r_mid + x] = false; } else if !center && dark_neighbors >= 7 { dark[r_mid + x] = true; }
                }
            }
        }
    }
    BinaryImage { width, height, dark, }
}
#[derive(Copy, Clone, Debug)] struct FinderCluster { x: f64, y: f64, mod_size: f64, count: usize, }
#[inline] fn check_ratio_11311(counts: &[usize; 5], tol_ratio: f64) -> Option<f64> {
    if counts.contains(&0) { return None; }
    let total: usize = counts.iter().sum();
    if total < 7 { return None; }
    let u = (total as f64) / 7.0;
    let max_var = u * tol_ratio;
    if ((counts[0] as f64) - u).abs() <= max_var && ((counts[1] as f64) - u).abs() <= max_var
        && ((counts[2] as f64) - 3.0 * u).abs() <= 3.0 * max_var && ((counts[3] as f64) - u).abs() <= max_var && ((counts[4] as f64) - u).abs() <= max_var
    { Some(u) } else { None }
}
/// Measures a symmetric 5-run `dark:light:dark:light:dark` span centered at `(cx, cy)`
fn measure_line_11311(img: &BinaryImage, cx: isize, cy: isize, dx: isize, dy: isize, max_half_span: usize,) -> Option<([usize; 5], isize)> {
    if img.get_isize(cx, cy) != Some(true) { return None; }
    let limit = max_half_span as isize;
    let mut counts = [0usize; 5];
    counts[2] = 1;
    let mut step = 1isize;
    while step <= limit && img.get_isize(cx - step * dx, cy - step * dy) == Some(true) { counts[2] += 1; step += 1; }
    while step <= limit && img.get_isize(cx - step * dx, cy - step * dy) == Some(false) { counts[1] += 1; step += 1; }
    if counts[1] == 0 { return None; }
    while step <= limit && img.get_isize(cx - step * dx, cy - step * dy) == Some(true) { counts[0] += 1; step += 1; }
    if counts[0] == 0 { return None; }
    let mut pstep = 1isize;
    while pstep <= limit && img.get_isize(cx + pstep * dx, cy + pstep * dy) == Some(true) { counts[2] += 1; pstep += 1; }
    while pstep <= limit && img.get_isize(cx + pstep * dx, cy + pstep * dy) == Some(false) { counts[3] += 1; pstep += 1; }
    if counts[3] == 0 { return None; }
    while pstep <= limit && img.get_isize(cx + pstep * dx, cy + pstep * dy) == Some(true) { counts[4] += 1; pstep += 1; }
    if counts[4] == 0 { return None; }
    Some((counts, pstep))
}
fn verify_and_refine_finder(img: &BinaryImage, cand_x: f64, y: usize, h_total: usize,) -> Option<(f64, f64, f64)> {
    let max_half = h_total + (h_total / 2) + 4;
    let cx0 = cand_x.round() as isize;
    let cy0 = y as isize;
    let (v_counts, v_pstep) = measure_line_11311(img, cx0, cy0, 0, 1, max_half)?;
    let _v_u = check_ratio_11311(&v_counts, 0.58)?;
    let v_total: usize = v_counts.iter().sum();
    if (v_total as f64 - h_total as f64).abs() > (v_total.max(h_total) as f64) * 0.45 { return None; }
    let cy_f = (cy0 + v_pstep) as f64
        - (v_counts[4] as f64)
        - (v_counts[3] as f64)
        - 0.5 * (v_counts[2] as f64);
    let cy1 = cy_f.round() as isize;
    let (h2_counts, h2_pstep) = measure_line_11311(img, cx0, cy1, 1, 0, max_half)?;
    let _h2_u = check_ratio_11311(&h2_counts, 0.58)?;
    let h2_total: usize = h2_counts.iter().sum();
    if (v_total as f64 - h2_total as f64).abs() > (v_total.max(h2_total) as f64) * 0.45 { return None; }
    let cx_f = (cx0 + h2_pstep) as f64
        - (h2_counts[4] as f64)
        - (h2_counts[3] as f64)
        - 0.5 * (h2_counts[2] as f64);
    let cx1 = cx_f.round() as isize;
    let diag_half = max_half + max_half / 2;
    let d1_ok = measure_line_11311(img, cx1, cy1, 1, 1, diag_half).and_then(|(c, _)| check_ratio_11311(&c, 0.72)).is_some();
    let d2_ok = if d1_ok { true } else { measure_line_11311(img, cx1, cy1, 1, -1, diag_half).and_then(|(c, _)| check_ratio_11311(&c, 0.72)).is_some() };
    if !d2_ok { return None; }
    let est_mod = ((h2_total + v_total) as f64) / 14.0;
    Some((cx_f, cy_f, est_mod))
}
fn detect_finder_clusters(img: &BinaryImage) -> Vec<FinderCluster> {
    let mut clusters: Vec<FinderCluster> = Vec::new();
    for y in 0..img.height {
        let mut counts = [0usize; 5];
        let mut state = 0usize;
        for x in 0..img.width {
            if img.get(x, y) {
                if state % 2 == 1 { state += 1; }
                counts[state] += 1;
            } else if state % 2 == 1 { counts[state] += 1; } else if state == 4 {
                if check_ratio_11311(&counts, 0.58).is_some() {
                    let h_total: usize = counts.iter().sum();
                    let cand_x = (x as f64)
                        - (counts[4] as f64)
                        - (counts[3] as f64)
                        - 0.5 * (counts[2] as f64);
                    if let Some((fx, fy, fmod)) = verify_and_refine_finder(img, cand_x, y, h_total)
                    { merge_finder_hit(&mut clusters, fx, fy, fmod); }
                }
                counts[0] = counts[2];
                counts[1] = counts[3];
                counts[2] = counts[4];
                counts[3] = 1;
                counts[4] = 0;
                state = 3;
            } else { state += 1; counts[state] = 1; }
        }
        if state == 4 && check_ratio_11311(&counts, 0.58).is_some() {
            let h_total: usize = counts.iter().sum();
            let cand_x = (img.width as f64)
                - (counts[4] as f64)
                - (counts[3] as f64)
                - 0.5 * (counts[2] as f64);
            if let Some((fx, fy, fmod)) = verify_and_refine_finder(img, cand_x, y, h_total) { merge_finder_hit(&mut clusters, fx, fy, fmod); }
        }
    }
    clusters.retain(|c| c.count >= 2);
    clusters.sort_by_key(|c| std::cmp::Reverse(c.count));
    clusters.truncate(14);
    clusters
}
fn merge_finder_hit(clusters: &mut Vec<FinderCluster>, fx: f64, fy: f64, fmod: f64) {
    for c in clusters.iter_mut() {
        let dx = fx - c.x;
        let dy = fy - c.y;
        let dist_sq = dx * dx + dy * dy;
        let radius = c.mod_size.max(fmod) * 2.6;
        if dist_sq <= radius * radius && (fmod - c.mod_size).abs() <= c.mod_size.max(fmod) * 0.45
        {
            let w = c.count as f64;
            let nw = w + 1.0;
            c.x = (c.x * w + fx) / nw;
            c.y = (c.y * w + fy) / nw;
            c.mod_size = (c.mod_size * w + fmod) / nw;
            c.count += 1;
            return;
        }
    }
    clusters.push(FinderCluster { x: fx, y: fy, mod_size: fmod, count: 1, });
}
#[derive(Copy, Clone, Debug)] struct FinderTriple { tl: FinderCluster, tr: FinderCluster, bl: FinderCluster, score: f64, }
fn dist2d(ax: f64, ay: f64, bx: f64, by: f64) -> f64 { ((ax - bx) * (ax - bx) + (ay - by) * (ay - by)).sqrt() }
/// Identifies and orders valid `(TopLeft, TopRight, BottomLeft)` right-angle finder triangles
fn rank_finder_triples(clusters: &[FinderCluster]) -> Vec<FinderTriple> {
    let mut triples = Vec::new();
    if clusters.len() < 3 { return triples; }
    for i in 0..clusters.len() {
        for j in (i + 1)..clusters.len() {
            for k in (j + 1)..clusters.len() {
                let pts = [clusters[i], clusters[j], clusters[k]];
                let min_mod = pts[0].mod_size.min(pts[1].mod_size).min(pts[2].mod_size);
                let max_mod = pts[0].mod_size.max(pts[1].mod_size).max(pts[2].mod_size);
                if max_mod > min_mod * 1.85 { continue; }
                let d01 = dist2d(pts[0].x, pts[0].y, pts[1].x, pts[1].y);
                let d12 = dist2d(pts[1].x, pts[1].y, pts[2].x, pts[2].y);
                let d20 = dist2d(pts[2].x, pts[2].y, pts[0].x, pts[0].y);
                let (tl, p, q, arm_p, arm_q) = if d12 >= d01 && d12 >= d20 {
                    (pts[0], pts[1], pts[2], d01, d20)
                } else if d20 >= d01 && d20 >= d12 { (pts[1], pts[2], pts[0], d12, d01) } else { (pts[2], pts[0], pts[1], d20, d12) };
                let avg_mod = (tl.mod_size + p.mod_size + q.mod_size) / 3.0;
                if arm_p < avg_mod * 10.0 || arm_q < avg_mod * 10.0 { continue; }
                let arm_ratio = arm_p.max(arm_q) / arm_p.min(arm_q);
                if arm_ratio > 1.45 { continue; }
                let vpx = p.x - tl.x;
                let vpy = p.y - tl.y;
                let vqx = q.x - tl.x;
                let vqy = q.y - tl.y;
                let cos_angle = (vpx * vqx + vpy * vqy) / (arm_p * arm_q);
                if cos_angle.abs() > 0.38 { continue; }
                let cross = vpx * vqy - vpy * vqx;
                if cross.abs() < 1e-3 { continue; }
                let (tr, bl) = if cross > 0.0 { (p, q) } else { (q, p) };
                let weight_sum = (tl.count + tr.count + bl.count) as f64;
                let penalty = (arm_ratio - 1.0) * 20.0 + cos_angle.abs() * 25.0;
                triples.push(FinderTriple { tl, tr, bl, score: weight_sum - penalty, });
            }
        }
    }
    triples.sort_by(|a, b| b.score.total_cmp(&a.score));
    triples.truncate(6);
    triples
}
#[derive(Copy, Clone, Debug)] struct Homography2D { h: [f64; 9], }
impl Homography2D {
    #[inline] fn map(&self, u: f64, v: f64) -> (f64, f64) {
        let denom = self.h[6] * u + self.h[7] * v + self.h[8];
        let inv = if denom.abs() > 1e-12 { 1.0 / denom } else { 1.0 };
        let x = (self.h[0] * u + self.h[1] * v + self.h[2]) * inv;
        let y = (self.h[3] * u + self.h[4] * v + self.h[5]) * inv;
        (x, y)
    }
}
/// Solves the 8-DOF 2D projective homography mapping 4 source `(u, v)` coordinates
fn solve_homography_4pt(src: [(f64, f64); 4], dst: [(f64, f64); 4]) -> Option<Homography2D> {
    let mut a = [[0.0f64; 9]; 8];
    for i in 0..4 {
        let (u, v) = src[i];
        let (x, y) = dst[i];
        let r0 = 2 * i;
        let r1 = r0 + 1;
        a[r0] = [u, v, 1.0, 0.0, 0.0, 0.0, -u * x, -v * x, x];
        a[r1] = [0.0, 0.0, 0.0, u, v, 1.0, -u * y, -v * y, y];
    }
    for col in 0..8 {
        let mut pivot_row = col;
        let mut pivot_val = a[col][col].abs();
        for (r, row) in a.iter().enumerate().skip(col + 1) { let v = row[col].abs(); if v > pivot_val { pivot_val = v; pivot_row = r; } }
        if pivot_val < 1e-11 { return None; }
        if pivot_row != col { a.swap(col, pivot_row); }
        let diag = a[col][col];
        for elem in a[col].iter_mut().skip(col) { *elem /= diag; }
        let pivot_tail = a[col];
        for (r, row) in a.iter_mut().enumerate() {
            if r == col { continue; }
            let factor = row[col];
            if factor.abs() > 0.0 { for (dst_elem, &piv_elem) in row.iter_mut().zip(pivot_tail.iter()).skip(col) { *dst_elem -= factor * piv_elem; } }
        }
    }
    Some(Homography2D { h: [a[0][8], a[1][8], a[2][8], a[3][8], a[4][8], a[5][8], a[6][8], a[7][8], 1.0], })
}
fn candidate_versions_for_triple(triple: &FinderTriple) -> Vec<u8> {
    let d_top = dist2d(triple.tl.x, triple.tl.y, triple.tr.x, triple.tr.y);
    let d_left = dist2d(triple.tl.x, triple.tl.y, triple.bl.x, triple.bl.y);
    let mod_top = 0.5 * (triple.tl.mod_size + triple.tr.mod_size);
    let mod_left = 0.5 * (triple.tl.mod_size + triple.bl.mod_size);
    let est_dim = 0.5 * (d_top / mod_top + d_left / mod_left) + 7.0;
    let v0 = (((est_dim - 17.0) / 4.0).round() as i32).clamp(1, 20);
    let mut out = Vec::with_capacity(5);
    for dv in [0i32, -1, 1, -2, 2] { let v = v0 + dv; if (1..=20).contains(&v) && !out.contains(&(v as u8)) { out.push(v as u8); } }
    out
}
/// Predicts a planar point `(u, v)` from `(TL, TR, BL)` accounting for 3D perspective depth
fn predict_perspective_point(triple: &FinderTriple, size: usize, u: f64, v: f64) -> (f64, f64) {
    let span = (size as f64) - 7.0;
    let lam = (u - 3.5) / span;
    let mu = (v - 3.5) / span;
    let w_tl = 1.0f64;
    let w_tr = (triple.tl.mod_size / triple.tr.mod_size).clamp(0.65, 1.55);
    let w_bl = (triple.tl.mod_size / triple.bl.mod_size).clamp(0.65, 1.55);
    let w_tl_coef = (1.0 - lam - mu) * w_tl;
    let w_tr_coef = lam * w_tr;
    let w_bl_coef = mu * w_bl;
    let denom = (w_tl_coef + w_tr_coef + w_bl_coef).max(0.25);
    let px = (w_tl_coef * triple.tl.x + w_tr_coef * triple.tr.x + w_bl_coef * triple.bl.x) / denom;
    let py = (w_tl_coef * triple.tl.y + w_tr_coef * triple.tr.y + w_bl_coef * triple.bl.y) / denom;
    (px, py)
}
/// Searches for the `5x5` Bottom-Right Alignment Pattern (`(S - 6.5, S - 6.5)`) near the
fn locate_bottom_right_alignment(img: &BinaryImage, triple: &FinderTriple, size: usize,) -> Option<(f64, f64)> {
    let target_uv = (size as f64) - 6.5;
    let (pred_x, pred_y) = predict_perspective_point(triple, size, target_uv, target_uv);
    let span = (size as f64) - 7.0;
    let br_scale = ((triple.tr.mod_size + triple.bl.mod_size) * 0.5) / triple.tl.mod_size;
    let eu_x = ((triple.tr.x - triple.tl.x) / span) * br_scale.clamp(0.7, 1.4);
    let eu_y = ((triple.tr.y - triple.tl.y) / span) * br_scale.clamp(0.7, 1.4);
    let ev_x = ((triple.bl.x - triple.tl.x) / span) * br_scale.clamp(0.7, 1.4);
    let ev_y = ((triple.bl.y - triple.tl.y) / span) * br_scale.clamp(0.7, 1.4);
    let local_mod = ((eu_x * eu_x + eu_y * eu_y).sqrt() + (ev_x * ev_x + ev_y * ev_y).sqrt()) * 0.5;
    if local_mod < 1.2 { return None; }
    let search_rad = ((local_mod * 9.5).ceil() as isize).max(8);
    let max_run = ((local_mod * 2.6).ceil() as isize).max(3);
    let min_x = ((pred_x.round() as isize) - search_rad).max(2) as usize;
    let max_x = ((pred_x.round() as isize) + search_rad).min(img.width as isize - 3) as usize;
    let min_y = ((pred_y.round() as isize) - search_rad).max(2) as usize;
    let max_y = ((pred_y.round() as isize) + search_rad).min(img.height as isize - 3) as usize;
    let mut best_pt: Option<(f64, f64)> = None;
    let mut best_score = 18.0f64;
    for y in min_y..=max_y {
        for x in min_x..=max_x {
            if !img.get(x, y) { continue; }
            let xi = x as isize;
            let yi = y as isize;
            let mut dl = 0isize;
            while dl < max_run && img.get_isize(xi - dl - 1, yi) == Some(true) { dl += 1; }
            let mut dr = 0isize;
            while dr < max_run && img.get_isize(xi + dr + 1, yi) == Some(true) { dr += 1; }
            let d_w = (dl + dr + 1) as f64;
            if d_w > local_mod * 2.3 { continue; }
            let mut ll = 0isize;
            while ll < max_run && img.get_isize(xi - dl - 1 - ll, yi) == Some(false) { ll += 1; }
            let mut lr = 0isize;
            while lr < max_run && img.get_isize(xi + dr + 1 + lr, yi) == Some(false) { lr += 1; }
            if ll == 0 || lr == 0 || (ll as f64) > local_mod * 2.4 || (lr as f64) > local_mod * 2.4
            { continue; }
            let mut du = 0isize;
            while du < max_run && img.get_isize(xi, yi - du - 1) == Some(true) { du += 1; }
            let mut dd = 0isize;
            while dd < max_run && img.get_isize(xi, yi + dd + 1) == Some(true) { dd += 1; }
            let d_h = (du + dd + 1) as f64;
            if d_h > local_mod * 2.3 { continue; }
            let mut lu = 0isize;
            while lu < max_run && img.get_isize(xi, yi - du - 1 - lu) == Some(false) { lu += 1; }
            let mut ld = 0isize;
            while ld < max_run && img.get_isize(xi, yi + dd + 1 + ld) == Some(false) { ld += 1; }
            if lu == 0 || ld == 0 || (lu as f64) > local_mod * 2.4 || (ld as f64) > local_mod * 2.4
            { continue; }
            let cx = (xi - dl) as f64 + 0.5 * d_w;
            let cy = (yi - du) as f64 + 0.5 * d_h;
            let mut matches = 0usize;
            for rv in -2isize..=2isize {
                for cu in -2isize..=2isize {
                    let sx = cx + (cu as f64) * eu_x + (rv as f64) * ev_x;
                    let sy = cy + (cu as f64) * eu_y + (rv as f64) * ev_y;
                    let expected = cu.abs() == 2 || rv.abs() == 2 || (cu == 0 && rv == 0);
                    if img.sample_subpixel(sx, sy) == Some(expected) { matches += 1; }
                }
            }
            if matches < 20 { continue; }
            let dist_mod = dist2d(cx, cy, pred_x, pred_y) / local_mod;
            let score = (matches as f64) - 0.18 * dist_mod;
            if score > best_score { best_score = score; best_pt = Some((cx, cy)); }
        }
    }
    best_pt
}
/// Traces the outer right edge of `TR` (`u = S`) and outer bottom edge of `BL` (`v = S`)
fn locate_outer_quiet_corner(img: &BinaryImage, triple: &FinderTriple, size: usize,) -> Option<(f64, f64)> {
    let span = (size as f64) - 7.0;
    let eu_x = (triple.tr.x - triple.tl.x) / span;
    let eu_y = (triple.tr.y - triple.tl.y) / span;
    let ev_x = (triple.bl.x - triple.tl.x) / span;
    let ev_y = (triple.bl.y - triple.tl.y) / span;
    let eu_len = (eu_x * eu_x + eu_y * eu_y).sqrt().max(1.0);
    let ev_len = (ev_x * ev_x + ev_y * ev_y).sqrt().max(1.0);
    let mut right_pts = Vec::with_capacity(7);
    for k in -2isize..=2isize {
        let kf = (k as f64) * 0.9;
        let base_x = triple.tr.x + kf * ev_x + 2.5 * eu_x;
        let base_y = triple.tr.y + kf * ev_y + 2.5 * eu_y;
        let mut last_dark = None;
        let steps = ((eu_len * 2.5) as usize).max(6);
        for s in 0..=steps {
            let t = (s as f64) / (steps as f64) * 2.2;
            let px = base_x + t * eu_x;
            let py = base_y + t * eu_y;
            if img.sample_subpixel(px, py) == Some(true) {
                last_dark = Some((px + (0.5 / eu_len) * eu_x, py + (0.5 / eu_len) * eu_y));
            } else if last_dark.is_some() { break; }
        }
        if let Some(p) = last_dark { right_pts.push(p); }
    }
    let mut bottom_pts = Vec::with_capacity(7);
    for k in -2isize..=2isize {
        let kf = (k as f64) * 0.9;
        let base_x = triple.bl.x + kf * eu_x + 2.5 * ev_x;
        let base_y = triple.bl.y + kf * eu_y + 2.5 * ev_y;
        let mut last_dark = None;
        let steps = ((ev_len * 2.5) as usize).max(6);
        for s in 0..=steps {
            let t = (s as f64) / (steps as f64) * 2.2;
            let px = base_x + t * ev_x;
            let py = base_y + t * ev_y;
            if img.sample_subpixel(px, py) == Some(true) {
                last_dark = Some((px + (0.5 / ev_len) * ev_x, py + (0.5 / ev_len) * ev_y));
            } else if last_dark.is_some() { break; }
        }
        if let Some(p) = last_dark { bottom_pts.push(p); }
    }
    if right_pts.len() < 2 || bottom_pts.len() < 2 { return None; }
    let (r0, r1) = (right_pts[0], *right_pts.last()?);
    let (b0, b1) = (bottom_pts[0], *bottom_pts.last()?);
    intersect_lines(r0, r1, b0, b1)
}
fn intersect_lines(a0: (f64, f64), a1: (f64, f64), b0: (f64, f64), b1: (f64, f64),) -> Option<(f64, f64)> {
    let dax = a1.0 - a0.0;
    let day = a1.1 - a0.1;
    let dbx = b1.0 - b0.0;
    let dby = b1.1 - b0.1;
    let det = dax * dby - day * dbx;
    if det.abs() < 1e-6 { return None; }
    let t = ((b0.0 - a0.0) * dby - (b0.1 - a0.1) * dbx) / det;
    Some((a0.0 + t * dax, a0.1 + t * day))
}
fn build_candidate_homographies(img: &BinaryImage, triple: &FinderTriple, version: u8,) -> Vec<Homography2D> {
    if !(1..=20).contains(&version) { return Vec::new(); }
    let size = qr_matrix_size_for_version(version);
    let sf = size as f64;
    let base_src = [(3.5, 3.5), (sf - 3.5, 3.5), (3.5, sf - 3.5)];
    let base_dst = [(triple.tl.x, triple.tl.y), (triple.tr.x, triple.tr.y), (triple.bl.x, triple.bl.y)];
    let mut out = Vec::with_capacity(3);
    if version >= 2 {
        if let Some(br_align) = locate_bottom_right_alignment(img, triple, size) {
            if let Some(h) = solve_homography_4pt(
                [base_src[0], base_src[1], base_src[2], (sf - 6.5, sf - 6.5)], [base_dst[0], base_dst[1], base_dst[2], br_align],
            ) { out.push(h); }
        }
    }
    if let Some(corner_ss) = locate_outer_quiet_corner(img, triple, size) {
        if let Some(h) = solve_homography_4pt(
            [base_src[0], base_src[1], base_src[2], (sf, sf)], [base_dst[0], base_dst[1], base_dst[2], corner_ss],
        ) { out.push(h); }
    }
    let pred_br = predict_perspective_point(triple, size, sf - 3.5, sf - 3.5);
    if let Some(h) = solve_homography_4pt(
        [base_src[0], base_src[1], base_src[2], (sf - 3.5, sf - 3.5)], [base_dst[0], base_dst[1], base_dst[2], pred_br],
    ) { out.push(h); }
    out
}
fn sample_qr_grid(img: &BinaryImage, homography: &Homography2D, size: usize) -> Option<Vec<bool>> {
    let mut modules = vec![false; size * size];
    const SUB_OFFSETS: [(f64, f64); 5] = [(0.0, 0.0), (-0.16, 0.0), (0.16, 0.0), (0.0, -0.16), (0.0, 0.16)];
    for r in 0..size {
        let vc = (r as f64) + 0.5;
        for c in 0..size {
            let uc = (c as f64) + 0.5;
            let mut votes_dark = 0u8;
            let mut votes_total = 0u8;
            for &(du, dv) in &SUB_OFFSETS {
                let (px, py) = homography.map(uc + du, vc + dv);
                if let Some(d) = img.sample_subpixel(px, py) { votes_total += 1; if d { votes_dark += 1; } }
            }
            if votes_total == 0 { return None; }
            modules[r * size + c] = votes_dark * 2 > votes_total;
        }
    }
    Some(modules)
}
const fn encode_bch15_5(data5: u16) -> u16 {
    let mut rem = data5 << 10;
    let mut bit = 14usize;
    loop {
        if ((rem >> bit) & 1) != 0 { rem ^= 0x537 << (bit - 10); }
        if bit == 10 { break; }
        bit -= 1;
    }
    ((data5 << 10) | rem) ^ 0x5412
}
/// Decodes a pair of 15-bit format words using minimum-distance BCH(15, 5) lookup (`d_min = 7`,
fn decode_format_info(modules: &[bool], size: usize) -> Option<(EcLevel, u8)> {
    let bit_at = |r: usize, c: usize| -> u16 { u16::from(modules[r * size + c]) };
    let mut fmt1 = 0u16;
    for i in 0..=5usize { fmt1 |= bit_at(8, i) << (14 - i); }
    fmt1 |= bit_at(8, 7) << 8;
    fmt1 |= bit_at(8, 8) << 7;
    fmt1 |= bit_at(7, 8) << 6;
    for i in 0..=5usize { fmt1 |= bit_at(5 - i, 8) << (5 - i); }
    let mut fmt2 = 0u16;
    for i in 0..7usize { fmt2 |= bit_at(size - 1 - i, 8) << (14 - i); }
    for i in 0..8usize { fmt2 |= bit_at(8, size - 8 + i) << (7 - i); }
    let mut best_data5 = 0u16;
    let mut best_dist = 4u32;
    for data5 in 0u16..32u16 {
        let cw = encode_bch15_5(data5);
        let d = (fmt1 ^ cw).count_ones().min((fmt2 ^ cw).count_ones());
        if d < best_dist { best_dist = d; best_data5 = data5; }
    }
    if best_dist > 3 { return None; }
    let ec_bits = (best_data5 >> 3) & 0b11;
    let mask_id = (best_data5 & 0b111) as u8;
    let ec = match ec_bits { 0b01 => EcLevel::L, 0b00 => EcLevel::M, _ => return None, };
    Some((ec, mask_id))
}
fn build_function_module_mask(version: u8, size: usize) -> Vec<bool> {
    let mut is_func = vec![false; size * size];
    let mut mark = |r: usize, c: usize| { is_func[r * size + c] = true; };
    for &(top, left) in &[(0usize, 0usize), (0, size - 7), (size - 7, 0)] {
        for r_off in -1isize..=7isize {
            for c_off in -1isize..=7isize {
                let rr = top as isize + r_off;
                let cc = left as isize + c_off;
                if rr >= 0 && cc >= 0 && (rr as usize) < size && (cc as usize) < size { mark(rr as usize, cc as usize); }
            }
        }
    }
    for i in 8..(size - 8) { mark(6, i); mark(i, 6); }
    let coords = ALIGNMENT_COORDS[(version - 1) as usize];
    for &r in coords {
        for &c in coords {
            let overlaps_tl = r < 9 && c < 9;
            let overlaps_tr = r < 9 && c >= size - 8;
            let overlaps_bl = r >= size - 8 && c < 9;
            if !overlaps_tl && !overlaps_tr && !overlaps_bl {
                for dr in -2isize..=2isize { for dc in -2isize..=2isize { mark((r as isize + dr) as usize, (c as isize + dc) as usize); } }
            }
        }
    }
    mark(size - 8, 8);
    for i in 0..=8 { if i != 6 { mark(8, i); mark(i, 8); } }
    for i in (size - 8)..size { mark(8, i); }
    for i in (size - 7)..size { mark(i, 8); }
    if version >= 7 { for i in 0..18usize { let a = size - 11 + (i % 3); let b = i / 3; mark(a, b); mark(b, a); } }
    is_func
}
#[inline] fn mask_predicate(mask_id: u8, r: usize, c: usize) -> bool {
    match mask_id {
        0 => (r + c) % 2 == 0, 1 => r % 2 == 0, 2 => c % 3 == 0, 3 => (r + c) % 3 == 0, 4 => ((r / 2) + (c / 3)) % 2 == 0,
        5 => ((r * c) % 2) + ((r * c) % 3) == 0, 6 => (((r * c) % 2) + ((r * c) % 3)) % 2 == 0, 7 => (((r + c) % 2) + ((r * c) % 3)) % 2 == 0, _ => false,
    }
}
fn extract_and_decode_qr_matrix(modules: &[bool], version: u8) -> Option<String> {
    if !(1..=20).contains(&version) { return None; }
    let size = qr_matrix_size_for_version(version);
    if modules.len() != size * size { return None; }
    let (ec_level, mask_id) = decode_format_info(modules, size)?;
    let spec = block_spec(version, ec_level);
    let is_func = build_function_module_mask(version, size);
    let total_cw = spec.total_codewords();
    let needed_bits = total_cw * 8;
    let mut cw = vec![0u8; total_cw];
    let mut bit_idx = 0usize;
    let mut upward = true;
    let mut col = (size as isize) - 1;
    while col > 0 {
        if col == 6 { col -= 1; }
        for step in 0..size {
            let row = if upward { size - 1 - step } else { step };
            for dc in 0..=1isize {
                let c = (col - dc) as usize;
                let idx = row * size + c;
                if !is_func[idx] {
                    if bit_idx < needed_bits {
                        let unmasked = modules[idx] ^ mask_predicate(mask_id, row, c);
                        if unmasked { cw[bit_idx / 8] |= 1 << (7 - (bit_idx % 8)); }
                    }
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        col -= 2;
    }
    if bit_idx < needed_bits { return None; }
    let total_blocks = spec.total_blocks();
    let max_data_len = if spec.g2_blocks > 0 { spec.g2_data } else { spec.g1_data };
    let mut blocks: Vec<Vec<u8>> = (0..total_blocks).map(|b| {
            let dlen = if b < spec.g1_blocks { spec.g1_data } else { spec.g2_data };
            Vec::with_capacity(dlen + spec.ec_per_block)
        }).collect();
    let mut pos = 0usize;
    for col_idx in 0..max_data_len {
        for (blk_idx, block) in blocks.iter_mut().enumerate() {
            let dlen = if blk_idx < spec.g1_blocks { spec.g1_data } else { spec.g2_data };
            if col_idx < dlen { block.push(cw[pos]); pos += 1; }
        }
    }
    for _ in 0..spec.ec_per_block { for block in &mut blocks { block.push(cw[pos]); pos += 1; } }
    let mut data_cw = Vec::with_capacity(spec.total_data_codewords());
    for (blk_idx, block) in blocks.iter_mut().enumerate() {
        let dlen = if blk_idx < spec.g1_blocks { spec.g1_data } else { spec.g2_data };
        if !valid_rs_params_kernel(dlen, spec.ec_per_block) { return None; }
        rs_decode_in_place(block, spec.ec_per_block).ok()?;
        data_cw.extend_from_slice(&block[..dlen]);
    }
    parse_byte_mode_payload(&data_cw, version)
}
struct BitReader<'a> { bytes: &'a [u8], bit_pos: usize, }
impl<'a> BitReader<'a> {
    fn new(bytes: &'a [u8]) -> Self { Self { bytes, bit_pos: 0 } }
    fn remaining(&self) -> usize { (self.bytes.len() * 8).saturating_sub(self.bit_pos) }
    fn read_bits(&mut self, count: usize) -> Option<usize> {
        if count > self.remaining() { return None; }
        let mut val = 0usize;
        for _ in 0..count {
            let byte = self.bytes[self.bit_pos / 8];
            let shift = 7 - (self.bit_pos % 8);
            val = (val << 1) | usize::from((byte >> shift) & 1);
            self.bit_pos += 1;
        }
        Some(val)
    }
}
fn parse_byte_mode_payload(data_cw: &[u8], version: u8) -> Option<String> {
    let mut reader = BitReader::new(data_cw);
    let count_bits = if version <= 9 { 8 } else { 16 };
    let mut out_bytes = Vec::new();
    let mut saw_segment = false;
    while reader.remaining() >= 4 {
        let mode = reader.read_bits(4)?;
        match mode {
            0b0000 => break, 0b0100 => {
                let char_count = reader.read_bits(count_bits)?;
                if char_count * 8 > reader.remaining() { return None; }
                out_bytes.reserve(char_count);
                for _ in 0..char_count { out_bytes.push(reader.read_bits(8)? as u8); }
                saw_segment = true;
            }
            _ => return None,
        }
    }
    if !saw_segment { return None; }
    String::from_utf8(out_bytes).ok()
}
fn decode_from_binary_image(img: &BinaryImage) -> Option<String> {
    let clusters = detect_finder_clusters(img);
    let triples = rank_finder_triples(&clusters);
    for triple in &triples {
        let versions = candidate_versions_for_triple(triple);
        for version in versions {
            if !(1..=20).contains(&version) { continue; }
            let size = qr_matrix_size_for_version(version);
            let homographies = build_candidate_homographies(img, triple, version);
            for h in &homographies {
                if let Some(grid) = sample_qr_grid(img, h, size) {
                    if let Some(decoded) = extract_and_decode_qr_matrix(&grid, version) { return Some(decoded); }
                }
            }
        }
    }
    None
}
/// Detects and decodes an ISO/IEC 18004 Byte-Mode QR Code (Versions `1..=20`, EC `L` or `M`)
#[must_use] pub fn decode_qr_luminance(y_plane: &[u8], width: usize, height: usize, row_stride: usize,) -> Option<String> {
    if width < 21 || height < 21 || row_stride < width { return None; }
    let min_len = height.checked_sub(1)?.checked_mul(row_stride)?.checked_add(width)?;
    if y_plane.len() < min_len { return None; }
    let sat = build_integral_image(y_plane, width, height, row_stride);
    let primary_s = (width.min(height) / 8).max(9);
    let bin_primary = threshold_from_integral(y_plane, &sat, width, height, row_stride, primary_s);
    if let Some(text) = decode_from_binary_image(&bin_primary) { return Some(text); }
    let wide_s = (width.min(height) / 3).max(17);
    if wide_s != primary_s {
        let bin_wide = threshold_from_integral(y_plane, &sat, width, height, row_stride, wide_s);
        if let Some(text) = decode_from_binary_image(&bin_wide) { return Some(text); }
    }
    None
}
#[cfg(test)] mod tests {
    use super::*;
    use crate::transport::LivePairTicket;
    use crate::qr_svg::{QrMatrix, encode_qr_matrix_with_ec};
    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
    }
    fn sample_205_byte_pair_uri() -> String {
        let ticket = LivePairTicket {
            udp_addr: "127.0.0.1:51820".to_string(), peer_id: vec![0x42; 32], handle: "@moss-lab.myc".to_string(), display_name: String::new(), ek_blake3_pin: vec![0xA7; 32],
            invite_psk: vec![0xD9; 32], candidates: Vec::new(), bridges: Vec::new(),
        };
        let uri = ticket.encode_uri().expect("encode LivePairTicket");
        assert_eq!(uri.len(), 205);
        uri
    }
    /// Renders `matrix` onto a `(width x height)` luminance buffer (`row_stride >= width`)
    fn render_synthetic_camera_frame(
        matrix: &QrMatrix, width: usize, height: usize, row_stride: usize, module_px: usize, salt_pepper_permille: u64,
    ) -> Vec<u8> {
        let vb = matrix.viewbox_size();
        let qr_px = vb * module_px;
        let x_off = (width - qr_px) / 2;
        let y_off = (height - qr_px) / 2;
        let mut buf = vec![0u8; height * row_stride];
        let mut rng = SplitMix64(0x5152_4356_2026_0001);
        for y in 0..height {
            let fy = (y as f64) / (height as f64);
            for x in 0..width {
                let fx = (x as f64) / (width as f64);
                let white_level = 115.0 + 130.0 * (0.55 * fx + 0.45 * fy);
                let black_level = white_level * 0.14;
                let is_dark = if x >= x_off && x < x_off + qr_px && y >= y_off && y < y_off + qr_px
                {
                    let mx = (x - x_off) / module_px;
                    let my = (y - y_off) / module_px;
                    if mx >= matrix.quiet_zone && mx < matrix.quiet_zone + matrix.size && my >= matrix.quiet_zone && my < matrix.quiet_zone + matrix.size
                    { matrix.get(my - matrix.quiet_zone, mx - matrix.quiet_zone) } else { false }
                } else {
                    false
                };
                let mut lum = if is_dark { black_level } else { white_level }.round() as u8;
                if salt_pepper_permille > 0 && (rng.next_u64() % 1_000) < salt_pepper_permille { lum = if (rng.next_u64() & 1) == 0 { 0 } else { 255 }; }
                buf[y * row_stride + x] = lum;
            }
        }
        buf
    }
    #[test] fn decodes_205_byte_pair_uri_on_640x480_with_lighting_gradient_and_salt_pepper_noise() {
        let uri = sample_205_byte_pair_uri();
        let qr = encode_qr_matrix_with_ec(uri.as_bytes(), EcLevel::M).expect("encode V10-M QR");
        assert_eq!(qr.version, 10);
        let frame = render_synthetic_camera_frame(&qr, 640, 480, 640, 6, 12);
        let decoded = decode_qr_luminance(&frame, 640, 480, 640).expect("must detect and decode 205-byte QR under gradient + salt-and-pepper noise");
        assert_eq!(decoded, uri);
    }
}
