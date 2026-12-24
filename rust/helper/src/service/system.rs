//! O Helper no macOS: um LaunchDaemon, que o launchd inicia sem argumentos e que o app instala.

use crate::shutdown;

pub fn main() -> i32 {
    env_logger::init();
    crate::run(shutdown::requested())
}
