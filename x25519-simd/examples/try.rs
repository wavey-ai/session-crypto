#![allow(missing_docs)]
use std::hint::black_box; use std::time::Instant;
use x25519_simd::kernel::{self, Kernel};
fn unhex(s:&str)->[u8;32]{ core::array::from_fn(|i| u8::from_str_radix(&s[2*i..2*i+2],16).unwrap()) }
fn main(){
 let which = std::env::args().nth(1).unwrap_or_default();
 let rounds: usize = std::env::args().nth(2).map_or(400,|r|r.parse().unwrap());
 let k=unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
 let u=unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
 let want=unhex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
 let mut all: Vec<(String, Box<dyn Fn(&[u8;32],&[u8;32],&mut [u8;32])>)> = vec![];
 for kern in Kernel::available() { all.push((format!("{kern:?}"), Box::new(move |k,u,o| { kernel::shared_secret(kern,k,u,o).unwrap(); }))); }
 all.push(("public".into(), Box::new(|k,_,o| x25519_simd::public_key(k,o))));
 let mut nine=[0;32]; nine[0]=9;
 let mut a=[0;32]; let mut b=[0;32]; x25519_simd::public_key(&k,&mut a); x25519_simd::shared_secret(&k,&nine,&mut b).unwrap(); assert_eq!(a,b,"public");
 let mut times=vec![vec![];all.len()];
 for _ in 0..rounds { for (i,(n,f)) in all.iter().enumerate() { if !which.is_empty() && which!=*n {continue}
  let mut o=[0;32]; f(&k,&u,&mut o); assert!(o==want||n=="public","{n}");
  let t=Instant::now(); for _ in 0..10{ f(black_box(&k),black_box(&u),black_box(&mut o)); } times[i].push(t.elapsed().as_nanos() as f64/10.0); } }
 for ((n,_),t) in all.iter().zip(&mut times) { if t.is_empty(){continue} t.sort_by(f64::total_cmp); println!("{n:12} best {:8.0} ns  median {:8.0} ns", t[0], t[t.len()/2]); }
}
