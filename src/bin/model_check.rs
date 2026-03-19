use mesh_node::model::checker;
use stateright::Model;

fn main() {
    // Default to scenario B (broadcast) for the explorer UI.
    // Change to scenario_a() or scenario_c() as needed.
    println!("Starting Stateright explorer for mesh-node model...");
    println!("Open http://localhost:3000 in your browser.");

    checker::scenario_b()
        .checker()
        .threads(num_cpus())
        .serve("0.0.0.0:3000");
}

fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}
