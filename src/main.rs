use clap::Parser;

#[derive(Parser)]
#[command(
    name = "kittengrid",
    about,
    version = option_env!("KITTENGRID_CLI_VERSION").unwrap_or(env!("CARGO_PKG_VERSION")),
    arg_required_else_help = true
)]
struct Cli {}

fn main() {
    Cli::parse();
}
