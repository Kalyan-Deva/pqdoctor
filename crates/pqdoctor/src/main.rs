//! The pqdoctor command line. `pqdoctor::cli::run` takes a list of extra commands
//! (`cli::Extension`); this build has none.

fn main() -> std::process::ExitCode {
    pqdoctor::cli::run(std::env::args().skip(1).collect(), &[])
}
