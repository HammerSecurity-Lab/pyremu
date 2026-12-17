//! 终端输入与输出的后台线程.

mod ffi;
mod handle;
mod io;
mod rx;
mod term;
mod threads;
mod tx;

#[cfg(test)]
mod tests;
