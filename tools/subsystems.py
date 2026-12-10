#!/usr/bin/env python3
"""
The KartGib subsystem specification.

This is the machine-readable form of the roadmap. `tools/scaffold.py` reads
it and generates compiling scaffolding; `tools/scaffold.py --status` reads the
same list and reports what is real versus what is a stub.

Every entry is a promise the codebase has to keep. Adding a subsystem here
without implementing it is visible in the status report, which is the point.
"""

from scaffold import Field, Method, Param, Subsystem

# ---------------------------------------------------------------------------
# Shared parameter shorthands
# ---------------------------------------------------------------------------

P = Param
F = Field
M = Method


def ref(area: str, name: str) -> str:
    """The header path the generator will produce for a subsystem.

    Keeping this in one place means a cross-reference cannot drift away
    from the file the generator actually writes.
    """
    return f"{area}/{name}.hpp"


# ---------------------------------------------------------------------------
# HACKUPS -- the vehicle and on-foot power-up systems
# ---------------------------------------------------------------------------

_HACKUP_COMMON = M(
    "Apply",
    returns="void",
    params=[
        P("carrier", "HackupCarrier&"),
        P("delta", "float"),
    ],
    doc="Apply this hackup's effect for one tick",
)

_HACKUP_TICK = M(
    "Tick",
    returns="void",
    params=[P("carrier", "HackupCarrier&"), P("delta", "float")],
    doc="Advance the hackup's own timers",
)

_HACKUP_ACTIVE = M(
    "IsActive",
    returns="bool",
    params=[],
    const=True,
    doc="True while the hackup is running",
)

_HACKUPS: list[Subsystem] = []

# The base class every hackup derives from. This is a real interface, not
# a stub: it is the contract the HackupCarrier talks to.
_HACKUPS.append(
    Subsystem(
        name="Hackup",
        area="hackups",
        kind="class",
        doc="Base class for every Hackup.\n\n"
            "A Hackup is an in-game power-up. It is not a cheat against the\n"
            "player's machine or network; it is a legitimate, server-authoritative\n"
            "game mechanic themed as illicit software.\n\n"
            "Derived classes override Apply and Tick. The base class owns the\n"
            "shared lifetime: activation, duration, cooldown and the countdown\n"
            "that expires the effect.",
        headers=["core/kmath.hpp"],
        forward_decls=["class HackupCarrier;"],
        fields=[
            F("id", "uint32_t", "0", "Stable identifier"),
            F("duration_remaining", "float", "0.0f", "Seconds of effect left"),
            F("cooldown_remaining", "float", "0.0f", "Seconds until usable again"),
            F("active", "bool", "false", "Whether the effect is running"),
        ],
        methods=[
            M("Apply", params=[P("carrier", "HackupCarrier&"), P("delta", "float")],
              doc="Apply this hackup's effect for one tick"),
            M("Tick", params=[P("carrier", "HackupCarrier&"), P("delta", "float")],
              doc="Advance the hackup's own timers"),
            M("IsActive", returns="bool", params=[], const=True,
              doc="True while the hackup is running"),
            M("Activate", params=[P("duration", "float")],
              doc="Start the effect and reset its duration"),
            M("Deactivate", params=[],
              doc="End the effect early"),
        ],
    )
)

_HACKUPS.append(
    Subsystem(
        name="HackupCarrier",
        area="hackups",
        kind="class",
        doc="Holds the hackups a player is carrying and ticks them.\n\n"
            "A carrier can be a vehicle or an on-foot pilot. Hackups transfer\n"
            "between them: find Aimbot.exe on foot, get back in a kart, and the\n"
            "kart's railgun inherits it until it is consumed.",
        headers=["core/kmath.hpp", ref("hackups", "Hackup")],
        fields=[
            F("owned", "std::vector<std::shared_ptr<Hackup>>", "{}", "Owned hackups"),
            F("active", "std::vector<std::shared_ptr<Hackup>>", "{}", "Currently running hackups"),
            F("bandwidth", "float", "100.0f", "Cyber bandwidth pool"),
        ],
        methods=[
            M("Add", params=[P("hackup", "std::shared_ptr<Hackup>")], returns="bool",
              doc="Take ownership of a hackup"),
            M("Remove", params=[P("id", "uint32_t")], returns="bool",
              doc="Drop a hackup by id"),
            M("Activate", params=[P("id", "uint32_t")], returns="bool",
              doc="Activate a carried hackup"),
            M("DeactivateAll", params=[], doc="End every running hackup"),
            M("Tick", params=[P("delta", "float")], doc="Tick every owned and active hackup"),
            M("TransferTo", params=[P("other", "HackupCarrier&")], returns="int",
              doc="Move hackups to another carrier; returns how many moved"),
        ],
    )
)

# Each vehicle hackup from the design.
_VEHICLE_HACKUPS = [
    ("AimbotHackup", "AIMBOT", "Snaps the railgun toward the nearest valid enemy in a limited cone",
     [F("cone_degrees", "float", "12.0f", "Maximum acquisition cone"),
      F("lock_time", "float", "0.25f", "Time to acquire a target"),
      F("shots_remaining", "int", "1", "Shots the hackup is good for")]),
    ("TriggerbotHackup", "TRIGGERBOT", "Fires automatically when a target crosses the reticle",
     [F("shots_remaining", "int", "1", "Shots the hackup is good for")]),
    ("SilentAimHackup", "SILENT_AIM", "Bends the shot slightly without turning the kart",
     [F("max_bend_degrees", "float", "2.0f", "Maximum angular correction")]),
    ("WallhackHackup", "WALLHACK", "Reveals enemy silhouettes through terrain",
     [F("duration", "float", "5.0f", "Seconds of effect"),
      F("range", "float", "150.0f", "Reveal radius in metres")]),
    ("EspHackup", "ESP", "Shows enemy name, distance, velocity and predicted direction",
     [F("duration", "float", "4.0f", "Seconds of effect"),
      F("range", "float", "200.0f", "Reveal radius in metres")]),
    ("RadarHackup", "RADAR", "Full minimap enemy tracking",
     [F("duration", "float", "6.0f", "Seconds of effect")]),
    ("SpeedhackHackup", "SPEEDHACK", "Extreme acceleration and top speed",
     [F("acceleration_multiplier", "float", "1.8f", "Acceleration scale"),
      F("top_speed_multiplier", "float", "1.5f", "Top speed scale"),
      F("handling_penalty", "float", "0.7f", "Grip scale while active")]),
    ("FlyhackHackup", "FLYHACK", "Temporary air control and hover",
     [F("duration", "float", "5.0f", "Seconds of effect"),
      F("energy", "float", "100.0f", "Energy pool")]),
    ("AntigravHackup", "ANTIGRAV", "Lowers effective gravity",
     [F("gravity_scale", "float", "0.4f", "Gravity scale while active"),
      F("duration", "float", "6.0f", "Seconds of effect")]),
    ("BunnyhopHackup", "BUNNYHOP", "Perfect landings preserve momentum and chain boosts",
     [F("momentum_retention", "float", "0.95f", "Momentum kept on a perfect landing")]),
    ("NoclipHackup", "NOCLIP", "Phases through selected track barriers and shortcut gates",
     [F("duration", "float", "4.0f", "Seconds of effect")]),
    ("TeleportHackup", "TELEPORT", "Blinks forward along the validated racing line",
     [F("distance", "float", "30.0f", "Blink distance in metres"),
      F("uses", "int", "3", "Remaining blinks")]),
    ("GodmodeHackup", "GODMODE", "Blocks one instagib hit, then the shield visibly breaks",
     [F("charges", "int", "1", "Hits that can be absorbed")]),
    ("LagswitchHackup", "LAGSWITCH", "Creates decoy ghosts; the real kart stays authoritative",
     [F("decoy_count", "int", "3", "Number of decoys"),
      F("duration", "float", "8.0f", "Seconds of effect")]),
    ("DdosHackup", "DDOS", "Gameplay-safe EMP pulse that disrupts nearby lock-ons",
     [F("radius", "float", "40.0f", "Effect radius in metres"),
      F("duration", "float", "2.0f", "Disruption duration")]),
    ("AdminHackup", "ADMIN", "Rare jackpot that randomly combines two or three hackups",
     [F("duration", "float", "3.0f", "Seconds of effect")]),
]

for _cls, _label, _doc, _fields in _VEHICLE_HACKUPS:
    _HACKUPS.append(
        Subsystem(
            name=_cls,
            area="hackups",
            kind="class",
            doc=f"{_label} -- {_doc}\n\n"
                "A Hackup is an in-game power-up. It is not a cheat against the\n"
                "player's machine or network; it is a legitimate, server-authoritative\n"
                "game mechanic that happens to be themed as illicit software.",
            fields=_fields,
            methods=[],
            headers=[ref("hackups", "Hackup")],
            base="Hackup",
        )
    )

# On-foot hackups.
_ONFOOT_HACKUPS = [
    ("BhopHackup", "BHop.exe", "Chained jumps preserve and increase momentum",
     [F("chain_window", "float", "0.25f", "Seconds between jumps that keeps the chain")]),
    ("WallhackFootHackup", "Wallhack.dll", "Temporary silhouettes through structures",
     [F("duration", "float", "5.0f", "Seconds of effect")]),
    ("AimbotFootHackup", "Aimbot.exe", "Limited assisted rail shot",
     [F("charges", "int", "1", "Remaining assisted shots")]),
    ("SpeedFootHackup", "Speed.exe", "Sprint and movement burst",
     [F("duration", "float", "4.0f", "Seconds of effect")]),
    ("LowGravityHackup", "LowGravity.cfg", "Huge jumps and aerial control",
     [F("gravity_scale", "float", "0.35f", "Gravity scale while active")]),
    ("GhostHackup", "Ghost.exe", "Briefly hides you from ESP and radar",
     [F("duration", "float", "6.0f", "Seconds of effect")]),
    ("ArmorPatchHackup", "ArmorPatch", "Survive one normally lethal hit",
     [F("charges", "int", "1", "Hits that can be absorbed")]),
    ("VehicleJackHackup", "VehicleJack", "Faster hostile vehicle takeover",
     [F("speed_multiplier", "float", "2.0f", "Hijack speed scale")]),
    ("EmpFootHackup", "EMP", "Temporarily disables nearby vehicle hackups",
     [F("radius", "float", "30.0f", "Effect radius in metres")]),
    ("AdminTokenHackup", "Admin Token", "Rare high-tier randomised ability",
     [F("duration", "float", "4.0f", "Seconds of effect")]),
]

for _cls, _label, _doc, _fields in _ONFOOT_HACKUPS:
    _HACKUPS.append(
        Subsystem(
            name=_cls,
            area="hackups",
            kind="class",
            doc=f"{_label} -- {_doc}",
            fields=_fields,
            methods=[],
            headers=[ref("hackups", "Hackup")],
            base="Hackup",
        )
    )


# ---------------------------------------------------------------------------
# PILOT -- Titanfall-style momentum-preserving traversal
# ---------------------------------------------------------------------------

PILOT = [
    Subsystem(
        name="PilotMoveConfig",
        area="pilot",
        kind="struct",
        doc="Tuning block for pilot traversal.\n\n"
            "There is deliberately no per-frame horizontal velocity cap. Acceleration\n"
            "and input contribution are capped; momentum that came from a vehicle, a\n"
            "ramp, an explosion or a movement chain is not.",
        header_only=True,
        fields=[
            F("run_speed", "float", "9.0f", "Walking speed (m/s)"),
            F("sprint_speed", "float", "13.0f", "Sprint speed (m/s)"),
            F("ground_accel", "float", "55.0f", "Ground acceleration (m/s^2)"),
            F("air_accel", "float", "18.0f", "Air acceleration (m/s^2)"),
            F("jump_speed", "float", "7.5f", "Jump impulse (m/s)"),
            F("double_jump_speed", "float", "7.0f", "Double jump impulse (m/s)"),
            F("wall_run_speed", "float", "15.0f", "Wall run target speed (m/s)"),
            F("wall_gravity", "float", "3.0f", "Gravity scale while wall running"),
            F("wall_kick_speed", "float", "9.0f", "Wall kick impulse (m/s)"),
            F("slide_friction", "float", "0.7f", "Slide friction coefficient"),
            F("max_carry_speed", "float", "45.0f", "Ceiling on carried momentum (m/s)"),
            F("eject_carry", "float", "0.75f", "Fraction of kart speed kept on eject"),
            F("eject_vertical", "float", "0.35f", "Vertical kick on eject"),
            F("bhop_window", "float", "0.2f", "Seconds between jumps that keeps momentum"),
        ],
    ),
    Subsystem(
        name="PilotState",
        area="pilot",
        kind="struct",
        doc="The pilot's authoritative state while on foot.",
        header_only=True,
        fields=[
            F("position", "Vec3", "Vec3(0.0f, 0.0f, 0.0f)", "World position"),
            F("velocity", "Vec3", "Vec3(0.0f, 0.0f, 0.0f)", "World velocity"),
            F("grounded", "bool", "false", "Whether the pilot is on a surface"),
            F("ground_normal", "Vec3", "Vec3(0.0f, 1.0f, 0.0f)", "Surface normal"),
            F("jumps_used", "int", "0", "Jumps used in the current airtime"),
            F("wall_run_timer", "float", "0.0f", "Remaining wall run time"),
            F("wall_normal", "Vec3", "Vec3(0.0f, 1.0f, 0.0f)", "Normal of the wall being run"),
            F("sliding", "bool", "false", "Whether the pilot is sliding"),
            F("mantling", "bool", "false", "Whether the pilot is mantling"),
            F("last_landing_was_perfect", "bool", "false", "Perfect landing flag for bunny hopping"),
            F("energy", "float", "100.0f", "Traversal energy pool"),
        ],
    ),
    Subsystem(
        name="PilotMovement",
        area="pilot",
        kind="class",
        doc="Momentum-preserving pilot traversal.\n\n"
            "The central rule: preserve velocity whenever the pilot executes a\n"
            "movement correctly. Sprint, slide, slide-jump, jump, double jump,\n"
            "wall run, wall kick, mantle, air strafe, bunny hop.",
        headers=["core/kmath.hpp", ref("pilot", "PilotState")],
        fields=[
            F("config_", "PilotMoveConfig", "PilotMoveConfig{}", "Tuning"),
            F("state_", "PilotState", "PilotState{}", "Authoritative state"),
        ],
        methods=[
            M("Update", params=[P("state", "PilotState&"), P("input", "const PilotInput&"), P("delta", "float")],
              doc="Advance the pilot by one tick"),
            M("TryJump", params=[P("state", "PilotState&")], returns="bool",
              doc="Attempt a jump; consumes a jump charge"),
            M("TryDoubleJump", params=[P("state", "PilotState&")], returns="bool",
              doc="Attempt a mid-air second jump"),
            M("TrySlide", params=[P("state", "PilotState&")], returns="bool",
              doc="Attempt to slide"),
            M("TrySlideJump", params=[P("state", "PilotState&")], returns="bool",
              doc="Attempt to slide-jump"),
            M("TryWallRun", params=[P("state", "PilotState&")], returns="bool",
              doc="Attempt to latch onto a wall and run along it"),
            M("TryWallKick", params=[P("state", "PilotState&")], returns="bool",
              doc="Attempt to kick off the wall being run"),
            M("TryMantle", params=[P("state", "PilotState&")], returns="bool",
              doc="Attempt to mantle onto a ledge"),
            M("ApplyAirStrafe", params=[P("state", "PilotState&"), P("yaw", "float")],
              doc="Apply an air strafe in the given yaw direction"),
            M("Eject", params=[P("state", "PilotState&"), P("kart_velocity", "const Vec3&"),
                                P("kart_up", "const Vec3&"), P("aim", "const Vec3&")],
              doc="Eject the pilot from a vehicle, carrying its momentum"),
            M("RegisterLanding", params=[P("state", "PilotState&"), P("vertical_speed", "float")],
              returns="bool", doc="Register a landing; true if the landing was perfect"),
        ],
    ),
    Subsystem(
        name="PilotInput",
        area="pilot",
        kind="struct",
        doc="Input for the on-foot pilot.",
        header_only=True,
        fields=[
            F("move_x", "float", "0.0f", "Strafe axis"),
            F("move_y", "float", "0.0f", "Forward axis"),
            F("jump", "bool", "false", "Jump pressed"),
            F("double_jump", "bool", "false", "Double jump pressed"),
            F("slide", "bool", "false", "Slide pressed"),
            F("sprint", "bool", "false", "Sprint held"),
            F("wall_kick", "bool", "false", "Wall kick pressed"),
            F("mantle", "bool", "false", "Mantle pressed"),
            F("yaw", "float", "0.0f", "Look yaw in radians"),
        ],
    ),
]


# ---------------------------------------------------------------------------
# MECHS -- drop-deployed walkers
# ---------------------------------------------------------------------------

MECHS = [
    Subsystem(
        name="MechConfig",
        area="mech",
        kind="struct",
        doc="Configuration for a procedurally generated mech.",
        header_only=True,
        fields=[
            F("name", "std::string", "\"KG-M\"", "Generated designation"),
            F("locomotion", "uint32_t", "0", "Locomotion archetype index"),
            F("armor", "float", "100.0f", "Armour pool"),
            F("speed", "float", "8.0f", "Base move speed (m/s)"),
            F("jump_impulse", "float", "0.0f", "Jump jet impulse"),
            F("left_weapon", "uint32_t", "0", "Left weapon seed"),
            F("right_weapon", "uint32_t", "0", "Right weapon seed"),
            F("shoulder_system", "uint32_t", "0", "Shoulder module seed"),
            F("hackup_module", "uint32_t", "0", "Installed hackup seed"),
            F("mobility_module", "uint32_t", "0", "Mobility module seed"),
        ],
    ),
    Subsystem(
        name="MechDropEvent",
        area="mech",
        kind="struct",
        doc="A mech drop in progress.\n\n"
            "A mech does not simply materialise. The beacon locks a landing vector,\n"
            "everyone nearby sees the incoming trajectory, and the pod itself is\n"
            "dangerous to stand under.",
        header_only=True,
        fields=[
            F("target_position", "Vec3", "Vec3(0.0f, 0.0f, 0.0f)", "Where the pod will land"),
            F("mech_config", "MechConfig", "MechConfig{}", "The mech being delivered"),
            F("time_to_land", "float", "8.0f", "Seconds until impact"),
            F("state", "uint32_t", "0", "0 beacon, 1 inbound, 2 landed, 3 deployed"),
            F("owner_id", "uint32_t", "0", "Player who called the drop"),
        ],
    ),
    Subsystem(
        name="MechFactory",
        area="mech",
        kind="class",
        doc="Deterministic procedural mech generation.\n\n"
            "MECH = chassis x locomotion x armour x reactor x left weapon x right\n"
            "weapon x shoulder system x hackup module x mobility module x drawback.\n"
            "The same seed always produces the same mech.",
        headers=["core/kmath.hpp", ref("mech", "MechConfig")],
        methods=[
            M("Generate", returns="MechConfig",
              params=[P("seed", "uint64_t"), P("name", "const std::string&")],
              doc="Generate a mech from a seed"),
            M("Encode", returns="std::string",
              params=[P("config", "const MechConfig&")],
              doc="Encode a mech as a stable DNA string"),
            M("Decode", returns="MechConfig",
              params=[P("dna", "const std::string&")],
              doc="Decode a mech from its DNA string"),
        ],
    ),
    Subsystem(
        name="MechDropManager",
        area="mech",
        kind="class",
        doc="Manages drop beacons, inbound pods, impacts and deployment.",
        headers=["core/kmath.hpp", ref("mech", "MechConfig"), ref("mech", "MechDropEvent")],
        methods=[
            M("CallDrop", returns="uint32_t",
              params=[P("owner_id", "uint32_t"), P("target", "const Vec3&"), P("seed", "uint64_t")],
              doc="Call a mech drop; returns the event id"),
            M("Update", params=[P("delta", "float")],
              doc="Advance all drop events"),
            M("FindDropZone", returns="bool",
              params=[P("candidate", "const Vec3&"), P("out", "Vec3&")],
              doc="Validate a candidate drop zone: sky clearance, ground support, escape routes"),
        ],
    ),
]


# ---------------------------------------------------------------------------
# CYBER COMBAT -- PvP hacking of other players' in-game systems
# ---------------------------------------------------------------------------

CYBER = [
    Subsystem(
        name="CyberTarget",
        area="cyber",
        kind="enum",
        doc="Which fictional in-game system a cyber attack is aimed at.\n\n"
            "These are abstract game systems, never simulations of real\n"
            "vulnerabilities.",
        header_only=True,
        enums=[
            {
                "name": "CyberTarget",
                "values": [
                    {"name": "None", "value": 0, "doc": "No target"},
                    {"name": "Hud", "value": 1, "doc": "The player's HUD"},
                    {"name": "Radar", "value": 2, "doc": "The player's radar"},
                    {"name": "Comms", "value": 3, "doc": "The player's comms"},
                    {"name": "Inventory", "value": 4, "doc": "The player's inventory"},
                    {"name": "Tracking", "value": 5, "doc": "The player's tracking status"},
                    {"name": "Navigation", "value": 6, "doc": "Vehicle navigation"},
                    {"name": "BoostController", "value": 7, "doc": "Vehicle boost"},
                    {"name": "Targeting", "value": 8, "doc": "Vehicle targeting"},
                    {"name": "Doors", "value": 9, "doc": "Vehicle doors"},
                    {"name": "Countermeasures", "value": 10, "doc": "Vehicle countermeasures"},
                    {"name": "Optics", "value": 11, "doc": "Mech optics"},
                    {"name": "Weapons", "value": 12, "doc": "Mech weapons"},
                    {"name": "JumpJets", "value": 13, "doc": "Mech jump jets"},
                    {"name": "Cooling", "value": 14, "doc": "Mech cooling"},
                    {"name": "Power", "value": 15, "doc": "Building power"},
                    {"name": "Logistics", "value": 16, "doc": "Base logistics"},
                    {"name": "Communications", "value": 17, "doc": "Region communications"},
                ],
            }
        ],
    ),
    Subsystem(
        name="CyberAttack",
        area="cyber",
        kind="struct",
        doc="An in-flight cyber attack: trace, exploit, payload, alert.",
        header_only=True,
        extra_includes=[ref("cyber", "CyberTarget")],
        fields=[
            F("attacker_id", "uint32_t", "0", "Who is attacking"),
            F("target_id", "uint32_t", "0", "Who is being attacked"),
            F("system", "CyberTarget", "CyberTarget::None", "Which system is targeted"),
            F("bandwidth_cost", "float", "20.0f", "Bandwidth consumed"),
            F("duration", "float", "3.0f", "Seconds the payload lasts"),
            F("alert_level", "float", "0.0f", "How aware the target is"),
            F("quarantined", "bool", "false", "Whether the target has isolated it"),
            F("landed", "bool", "false", "Whether the payload has applied"),
        ],
    ),
    Subsystem(
        name="CyberCombatSystem",
        area="cyber",
        kind="class",
        doc="Player-versus-player cyber combat.\n\n"
            "Both players have agency: the attacker traces, exploits and delivers\n"
            "a payload; the target either counters (quarantine, counter-hack) or\n"
            "ignores it and takes the hit. Bandwidth is the shared resource that\n"
            "makes attacking a choice against shooting and racing.",
        headers=["core/kmath.hpp", ref("cyber", "CyberAttack"), ref("cyber", "CyberTarget")],
        fields=[
            F("bandwidth", "float", "100.0f", "Attacker's remaining bandwidth"),
            F("regen_rate", "float", "5.0f", "Bandwidth regenerated per second"),
            F("active_attacks", "std::vector<CyberAttack>", "{}", "Attacks in flight"),
        ],
        methods=[
            M("Update", params=[P("delta", "float"), P("players", "std::vector<uint32_t>&")],
              doc="Advance cyber combat, regen bandwidth, apply landed payloads"),
            M("Launch", returns="bool",
              params=[P("attacker_id", "uint32_t"), P("target_id", "uint32_t"),
                      P("system", "CyberTarget")],
              doc="Attempt to launch a cyber attack"),
            M("Counter", returns="bool",
              params=[P("target_id", "uint32_t"), P("attack_index", "size_t")],
              doc="Attempt to counter an incoming attack"),
            M("ApplyPayload", params=[P("attack", "CyberAttack&"), P("target_id", "uint32_t")],
              doc="Apply a landed payload to its target"),
        ],
    ),
]


# ---------------------------------------------------------------------------
# PROCEDURAL WEAPONS -- the infinite arsenal
# ---------------------------------------------------------------------------

PROCWEAPONS = [
    Subsystem(
        name="WeaponPart",
        area="procweapons",
        kind="struct",
        doc="One generated part of a weapon.\n\n"
            "A weapon is assembled from parts: chassis, archetype, damage model,\n"
            "projectile behaviour, element, modifier, hackup, drawback, rarity and\n"
            "a cosmetic seed.",
        header_only=True,
        fields=[
            F("id", "uint32_t", "0", "Part identifier"),
            F("name", "std::string", "\"\"", "Display name"),
            F("power_cost", "float", "0.0f", "Power budget consumed"),
            F("tags", "uint32_t", "0", "Behavioural tags as a bitmask"),
        ],
    ),
    Subsystem(
        name="GeneratedWeapon",
        area="procweapons",
        kind="struct",
        doc="A procedurally generated weapon with a reproducible DNA.",
        header_only=True,
        fields=[
            F("dna", "std::string", "\"\"", "Stable DNA string, e.g. KG-7F21-91AE-C044"),
            F("seed", "uint64_t", "0", "Seed that produced this weapon"),
            F("parts", "std::vector<WeaponPart>", "{}", "Assembled parts"),
            F("total_power", "float", "0.0f", "Power budget consumed"),
            F("rarity", "uint32_t", "0", "0 common, 1 rare, 2 epic, 3 legendary, 4 corrupted, 5 glitched"),
        ],
    ),
    Subsystem(
        name="WeaponGenerator",
        area="procweapons",
        kind="class",
        doc="Deterministic procedural weapon generation with a power budget.\n\n"
            "Generated does not mean random garbage. Candidates are assembled,\n"
            "scored against a power budget, and accepted, mutated or rejected until\n"
            "something legal and interesting comes out. Rarity changes behaviour,\n"
            "not merely damage.",
        headers=["core/kmath.hpp", ref("procweapons", "GeneratedWeapon"), ref("procweapons", "WeaponPart")],
        methods=[
            M("Generate", returns="GeneratedWeapon",
              params=[P("seed", "uint64_t")],
              doc="Generate a weapon from a seed"),
            M("GenerateByFamily", returns="GeneratedWeapon",
              params=[P("seed", "uint64_t"), P("family", "const std::string&")],
              doc="Generate a weapon restricted to a family (railgun, shotgun, ...)"),
            M("Encode", returns="std::string",
              params=[P("weapon", "const GeneratedWeapon&")],
              doc="Encode the weapon's DNA"),
            M("Decode", returns="GeneratedWeapon",
              params=[P("dna", "const std::string&")],
              doc="Decode a weapon from its DNA"),
        ],
    ),
    Subsystem(
        name="LootEcosystem",
        area="procweapons",
        kind="class",
        doc="Assigns loot families to geography.\n\n"
            "Gothic districts favour railguns and curse-like drawbacks; industrial\n"
            "districts favour heavy vehicle weapons; cyber districts favour\n"
            "hackups; mountains favour precision; underground favours experimental\n"
            "and glitched equipment.",
        headers=["core/kmath.hpp", ref("procweapons", "GeneratedWeapon")],
        methods=[
            M("FamilyForBiome", returns="std::string",
              params=[P("biome", "const std::string&")],
              doc="The dominant loot family for a biome"),
            M("RollForLocation", returns="GeneratedWeapon",
              params=[P("seed", "uint64_t"), P("biome", "const std::string&"),
                      P("density", "float")],
              doc="Roll a weapon appropriate to a location"),
        ],
    ),
]


# ---------------------------------------------------------------------------
# WORLD GENERATION -- buildings, sockets, drop zones
# ---------------------------------------------------------------------------

WORLDGEN = [
    Subsystem(
        name="BuildingSocket",
        area="worldgen",
        kind="enum",
        doc="Kinds of building the generator can place, each with a gameplay purpose.",
        header_only=True,
        enums=[
            {
                "name": "BuildingSocket",
                "values": [
                    {"name": "Garage", "value": 0, "doc": "Vehicle storage and repair"},
                    {"name": "Armory", "value": 1, "doc": "Weapon and hackup vendor"},
                    {"name": "HackDen", "value": 2, "doc": "Cyber terminal hub"},
                    {"name": "SniperTower", "value": 3, "doc": "Elevated sightline"},
                    {"name": "Warehouse", "value": 4, "doc": "Cover and loot"},
                    {"name": "Castle", "value": 5, "doc": "Multi-level traversal"},
                    {"name": "ServiceTunnel", "value": 6, "doc": "Underground foot route"},
                    {"name": "UndergroundStation", "value": 7, "doc": "Transit hub"},
                    {"name": "ParkingStructure", "value": 8, "doc": "Vertical vehicle access"},
                    {"name": "BridgeInterior", "value": 9, "doc": "Cover inside a bridge"},
                    {"name": "Bunker", "value": 10, "doc": "Hardened, contested"},
                ],
            }
        ],
    ),
    Subsystem(
        name="GeneratedBuilding",
        area="worldgen",
        kind="struct",
        doc="A placed building with the metadata the generator reasons about.",
        header_only=True,
        fields=[
            F("socket", "BuildingSocket", "BuildingSocket::Garage", "Building kind"),
            F("position", "Vec3", "Vec3(0.0f, 0.0f, 0.0f)", "World position"),
            F("rotation", "float", "0.0f", "Facing in radians"),
            F("footprint", "float", "20.0f", "Footprint radius in metres"),
            F("height", "float", "8.0f", "Height in metres"),
            F("has_vehicle_access", "bool", "true", "Vehicles can enter"),
            F("has_foot_access", "bool", "true", "Pilots can enter"),
            F("loot_sockets", "uint32_t", "0", "Number of loot points"),
            F("hackup_sockets", "uint32_t", "0", "Number of hackup points"),
            F("vehicle_spawns", "uint32_t", "0", "Number of vehicle spawns"),
        ],
    ),
    Subsystem(
        name="WorldGenerator",
        area="worldgen",
        kind="class",
        doc="Generates the open world: terrain, road network, towns, race network,\n"
            "buildings and their interiors, businesses, the hackup network, loot and\n"
            "vehicle economies, and the player spawn/relevancy graph.\n\n"
            "The same seed always produces the same world.",
        headers=["core/kmath.hpp", ref("worldgen", "GeneratedBuilding")],
        methods=[
            M("Generate", returns="void",
              params=[P("seed", "uint64_t"), P("biome", "const std::string&")],
              doc="Generate the world for a seed"),
            M("PlaceBuilding", returns="GeneratedBuilding",
              params=[P("socket", "BuildingSocket"), P("position", "const Vec3&")],
              doc="Place a building of a given kind"),
            M("SelectCourse", returns="std::vector<uint32_t>",
              params=[P("course_kind", "const std::string&")],
              doc="Select a race course as a subset of the world's road graph"),
        ],
    ),
]


# ---------------------------------------------------------------------------
# WARFARE -- persistent faction conflict
# ---------------------------------------------------------------------------

WARFARE = [
    Subsystem(
        name="Faction",
        area="warfare",
        kind="enum",
        doc="KartGib's own organisations, each with a distinct doctrine.\n\n"
            "Doctrine changes economics and bonuses. Equipment is never hard-locked:\n"
            "players steal and use enemy hardware.",
        header_only=True,
        enums=[
            {
                "name": "Faction",
                "values": [
                    {"name": "Velocity", "value": 0, "doc": "Cars, racing, mobility, rapid deployment"},
                    {"name": "Aegis", "value": 1, "doc": "Heavy armour, mechs, territorial defence"},
                    {"name": "Null", "value": 2, "doc": "Infantry mobility, recon, electronic warfare"},
                    {"name": "Unaligned", "value": 3, "doc": "No faction"},
                ],
            }
        ],
    ),
    Subsystem(
        name="TerritoryNode",
        area="warfare",
        kind="struct",
        doc="A capturable location in the strategic topology.",
        header_only=True,
        fields=[
            F("id", "uint32_t", "0", "Node identifier"),
            F("kind", "uint32_t", "0", "What the node provides (power, mine, airfield, ...)"),
            F("position", "Vec3", "Vec3(0.0f, 0.0f, 0.0f)", "World position"),
            F("owner", "Faction", "Faction::Unaligned", "Current owner"),
            F("capture_progress", "float", "0.0f", "Capture progress, 0 to 1"),
            F("contested", "bool", "false", "Whether players from both sides are present"),
        ],
    ),
    Subsystem(
        name="WarDirector",
        area="warfare",
        kind="class",
        doc="Runs the persistent conflict: territory, fronts, logistics, convoys and\n"
            "generated operations.\n\n"
            "The front is derived continuously from captured infrastructure and player\n"
            "presence, never from a static frontline.",
        headers=["core/kmath.hpp", ref("warfare", "Faction"), ref("warfare", "TerritoryNode")],
        fields=[
            F("nodes", "std::vector<TerritoryNode>", "{}", "Capturable locations"),
            F("convoys", "std::vector<uint32_t>", "{}", "Active convoys"),
        ],
        methods=[
            M("Update", params=[P("delta", "float"), P("presence", "const std::map<uint32_t, uint32_t>&")],
              doc="Advance capture, fronts and logistics"),
            M("DeriveFront", returns="std::vector<uint32_t>",
              params=[],
              doc="Compute the current contested frontier"),
            M("GenerateOperation", returns="std::string",
              params=[P("seed", "uint64_t")],
              doc="Generate an operation around the frontier"),
            M("StartConvoy", returns="uint32_t",
              params=[P("faction", "Faction"), P("route", "const std::vector<uint32_t>&")],
              doc="Start a convoy along a route"),
        ],
    ),
]


# ---------------------------------------------------------------------------
# AUDIO, UI, REPLAY, NETWORK -- the supporting systems
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# SNAPSHOT -- RawrXD Snapshot Engine for autonomous agents and hotpatching
# ---------------------------------------------------------------------------

SNAPSHOT = [
    Subsystem(
        name="SnapshotTypes",
        area="snapshot",
        kind="enum",
        doc="Core type definitions for the snapshot engine.",
        header_only=True,
        enums=[
            {
                "name": "SnapshotMode",
                "values": [
                    {"name": "Lightweight", "value": 0, "doc": "File-level before/after snapshots, no repository crawl"},
                    {"name": "AgentTransaction", "value": 1, "doc": "Groups multiple edits into one reversible operation"},
                    {"name": "PerformanceExperiment", "value": 2, "doc": "Checkpoint source, apply optimization, rebuild, measure, restore on failure"},
                ],
            },
            {
                "name": "SnapshotStatus",
                "values": [
                    {"name": "Pending", "value": 0, "doc": "Snapshot created, not yet committed"},
                    {"name": "Committed", "value": 1, "doc": "Snapshot committed and verified"},
                    {"name": "RolledBack", "value": 2, "doc": "Snapshot was rolled back"},
                    {"name": "Failed", "value": 3, "doc": "Snapshot creation or verification failed"},
                ],
            },
            {
                "name": "ConflictPolicy",
                "values": [
                    {"name": "Abort", "value": 0, "doc": "Abort the operation on conflict"},
                    {"name": "Force", "value": 1, "doc": "Force overwrite, discarding concurrent changes"},
                    {"name": "Merge", "value": 2, "doc": "Attempt three-way merge"},
                ],
            },
        ],
    ),
    Subsystem(
        name="SnapshotConfig",
        area="snapshot",
        kind="struct",
        doc="Configuration for the snapshot engine.",
        header_only=True,
        fields=[
            F("repository_root", "std::filesystem::path", "std::filesystem::path{}", "Root of the repository to snapshot"),
            F("storage_path", "std::filesystem::path", "std::filesystem::path{}", "Where snapshots are stored (default: .rawrxd/snapshots)"),
            F("max_storage_gb", "uint64_t", "10", "Maximum storage quota in gigabytes"),
            F("max_snapshots", "uint32_t", "1000", "Maximum number of snapshots to retain"),
            F("retention_days", "uint32_t", "30", "Days to retain snapshots before garbage collection"),
            F("excluded_patterns", "std::vector<std::string>", "\"[\\\"*.gguf\\\", \\\"*.bin\\\", \\\"*.safetensors\\\", \\\".git/**\\\", \\\"build/**\\\", \\\"out/**\\\", \\\"*.obj\\\", \\\"*.exe\\\", \\\"*.dll\\\", \\\"*.pdb\\\", \\\"*.ilk\\\"]\"", "Glob patterns to exclude from snapshots"),
            F("include_untracked", "bool", "true", "Preserve untracked source files"),
            F("verify_checksums", "bool", "true", "Verify SHA-256 on restore"),
            F("atomic_writes", "bool", "true", "Use atomic file replacement"),
            F("journal_enabled", "bool", "true", "Enable write-ahead journal for crash recovery"),
        ],
    ),
    Subsystem(
        name="FileSnapshot",
        area="snapshot",
        kind="struct",
        doc="A single file's snapshot record.",
        header_only=True,
        extra_includes=[ref("snapshot", "SnapshotTypes")],
        fields=[
            F("path", "std::string", "\"\"", "Repository-relative path"),
            F("sha256_before", "std::array<uint8_t, 32>", "{}", "Content hash before modification"),
            F("sha256_after", "std::array<uint8_t, 32>", "{}", "Content hash after modification"),
            F("size_before", "uint64_t", "0", "File size before modification"),
            F("size_after", "uint64_t", "0", "File size after modification"),
            F("modified_time", "std::chrono::system_clock::time_point", "std::chrono::system_clock::now()", "When the snapshot was taken"),
            F("agent_id", "std::string", "\"\"", "ID of the agent that created this snapshot"),
            F("task_id", "std::string", "\"\"", "ID of the task/operation"),
        ],
    ),
    Subsystem(
        name="SnapshotManifest",
        area="snapshot",
        kind="struct",
        doc="A complete snapshot manifest containing multiple file snapshots.",
        header_only=True,
        extra_includes=[ref("snapshot", "SnapshotTypes"), ref("snapshot", "FileSnapshot")],
        fields=[
            F("id", "std::string", "\"\"", "Unique snapshot ID (UUID)"),
            F("name", "std::string", "\"\"", "Human-readable name"),
            F("description", "std::string", "\"\"", "Optional description"),
            F("mode", "SnapshotMode", "SnapshotMode::Lightweight", "Snapshot mode"),
            F("status", "SnapshotStatus", "SnapshotStatus::Pending", "Current status"),
            F("created_time", "std::chrono::system_clock::time_point", "std::chrono::system_clock::now()", "When the snapshot was created"),
            F("committed_time", "std::chrono::system_clock::time_point", "std::chrono::system_clock::time_point{}", "When the snapshot was committed"),
            F("git_commit", "std::string", "\"\"", "Git commit hash at snapshot time"),
            F("git_branch", "std::string", "\"\"", "Git branch at snapshot time"),
            F("git_dirty", "bool", "false", "Whether the working tree was dirty"),
            F("agent_id", "std::string", "\"\"", "Agent that created the snapshot"),
            F("task_id", "std::string", "\"\"", "Task/operation ID"),
            F("files", "std::vector<FileSnapshot>", "{}", "Files captured in this snapshot"),
            F("parent_snapshot_id", "std::string", "\"\"", "Parent snapshot for undo/redo chain"),
            F("benchmark_data", "std::string", "\"\"", "JSON benchmark results for performance experiments"),
        ],
    ),
    Subsystem(
        name="JournalEntry",
        area="snapshot",
        kind="struct",
        doc="A write-ahead journal entry for crash recovery.",
        header_only=True,
        extra_includes=[ref("snapshot", "SnapshotTypes")],
        fields=[
            F("id", "std::string", "\"\"", "Unique entry ID"),
            F("snapshot_id", "std::string", "\"\"", "Associated snapshot ID"),
            F("operation", "std::string", "\"\"", "Operation type: create, modify, delete, commit, rollback"),
            F("file_path", "std::string", "\"\"", "Affected file path"),
            F("sha256_before", "std::array<uint8_t, 32>", "{}", "Hash before operation"),
            F("sha256_after", "std::array<uint8_t, 32>", "{}", "Hash after operation"),
            F("timestamp", "std::chrono::system_clock::time_point", "std::chrono::system_clock::now()", "When the entry was written"),
            F("completed", "bool", "false", "Whether the operation completed"),
        ],
    ),
    Subsystem(
        name="SnapshotStorage",
        area="snapshot",
        kind="class",
        doc="Content-addressed storage with deduplication, quotas, and garbage collection.\n\n"
            "Uses SHA-256 for content addressing. Identical file contents across\n"
            "snapshots are stored once. Implements LRU eviction with configurable\n"
            "quotas and retention policies.",
        headers=["core/kmath.hpp", ref("snapshot", "SnapshotConfig"), ref("snapshot", "SnapshotManifest"), ref("snapshot", "FileSnapshot")],
        methods=[
            M("Initialize", params=[P("config", "const SnapshotConfig&")], returns="bool",
              doc="Initialize storage at configured path"),
            M("Store", params=[P("data", "const std::vector<uint8_t>&")], returns="std::string",
              doc="Store data content-addressed; returns SHA-256 hex"),
            M("StoreFile", params=[P("path", "const std::filesystem::path&")], returns="std::string",
              doc="Store a file content-addressed; returns SHA-256 hex"),
            M("Retrieve", params=[P("sha256", "const std::string&"), P("out", "std::vector<uint8_t>&")], returns="bool",
              doc="Retrieve data by SHA-256 hex"),
            M("RetrieveToFile", params=[P("sha256", "const std::string&"), P("destination", "const std::filesystem::path&")], returns="bool",
              doc="Retrieve data to a file path"),
            M("Exists", params=[P("sha256", "const std::string&")], returns="bool",
              doc="Check if content exists in storage"),
            M("GetSize", params=[P("sha256", "const std::string&")], returns="uint64_t",
              doc="Get stored content size"),
            M("GetRefCount", params=[P("sha256", "const std::string&")], returns="uint32_t",
              doc="Get reference count for deduplicated content"),
            M("IncRef", params=[P("sha256", "const std::string&")], returns="void",
              doc="Increment reference count"),
            M("DecRef", params=[P("sha256", "const std::string&")], returns="void",
              doc="Decrement reference count; may trigger GC"),
            M("GarbageCollect", params=[], returns="uint64_t",
              doc="Run garbage collection; returns bytes freed"),
            M("EnforceQuota", params=[], returns="bool",
              doc="Enforce storage quota via LRU eviction"),
            M("GetStats", returns="std::string",
              doc="Get storage statistics as JSON"),
        ],
    ),
    Subsystem(
        name="SnapshotJournal",
        area="snapshot",
        kind="class",
        doc="Write-ahead journal for crash recovery.\n\n"
            "Every snapshot operation is journaled before execution. On startup,\n"
            "the journal is replayed to recover incomplete operations.",
        headers=["core/kmath.hpp", ref("snapshot", "SnapshotConfig"), ref("snapshot", "JournalEntry")],
        methods=[
            M("Initialize", params=[P("config", "const SnapshotConfig&")], returns="bool",
              doc="Initialize journal at configured path"),
            M("Write", params=[P("entry", "const JournalEntry&")], returns="bool",
              doc="Append a journal entry (fsync'd)"),
            M("MarkComplete", params=[P("entry_id", "const std::string&")], returns="bool",
              doc="Mark a journal entry as completed"),
            M("GetPending", returns="std::vector<JournalEntry>",
              doc="Get all incomplete journal entries"),
            M("Recover", params=[P("storage", "SnapshotStorage&"), P("manifests", "std::vector<SnapshotManifest>&")], returns="bool",
              doc="Recover from journal: replay or rollback incomplete ops"),
            M("Truncate", params=[P("before_time", "std::chrono::system_clock::time_point")], returns="void",
              doc="Remove completed entries before a timestamp"),
        ],
    ),
    Subsystem(
        name="SnapshotEngine",
        area="snapshot",
        kind="class",
        doc="RawrXD Snapshot Engine -- transactional autonomous experimentation.\n\n"
            "Provides incremental snapshots, agent checkpoints, hotpatch rollback,\n"
            "and performance experiment tracking. No full-tree scans on startup.",
        headers=["core/kmath.hpp", ref("snapshot", "SnapshotConfig"), ref("snapshot", "SnapshotManifest"), ref("snapshot", "FileSnapshot"), ref("snapshot", "SnapshotStorage"), ref("snapshot", "SnapshotJournal")],
        fields=[
            F("config_", "SnapshotConfig", "SnapshotConfig{}", "Engine configuration"),
            F("storage_", "SnapshotStorage", "SnapshotStorage{}", "Content-addressed storage"),
            F("journal_", "SnapshotJournal", "SnapshotJournal{}", "Write-ahead journal"),
            F("manifests_", "std::vector<SnapshotManifest>", "{}", "In-memory manifest index"),
            F("current_transaction_", "std::optional<SnapshotManifest>", "std::nullopt", "Active agent transaction"),
        ],
        methods=[
            M("Initialize", params=[P("config", "const SnapshotConfig&")], returns="bool",
              doc="Initialize the snapshot engine"),
            M("Shutdown", params=[], doc="Flush and shutdown"),
            M("CreateSnapshot", returns="SnapshotManifest",
              params=[P("name", "const std::string&"), P("mode", "SnapshotMode"), P("agent_id", "const std::string&"), P("task_id", "const std::string&"), P("description", "const std::string&", "\"\"")],
              doc="Create a new snapshot (Lightweight mode)"),
            M("BeginTransaction", returns="bool",
              params=[P("name", "const std::string&"), P("agent_id", "const std::string&"), P("task_id", "const std::string&")],
              doc="Begin an agent transaction (AgentTransaction mode)"),
            M("CaptureFile", returns="bool",
              params=[P("path", "const std::filesystem::path&")],
              doc="Capture a file before modification (must be called before write)"),
            M("CaptureFiles", returns="bool",
              params=[P("paths", "const std::vector<std::filesystem::path>&")],
              doc="Capture multiple files before modification"),
            M("CommitTransaction", returns="SnapshotManifest",
              params=[],
              doc="Commit the current agent transaction"),
            M("RollbackTransaction", returns="bool",
              params=[],
              doc="Rollback the current agent transaction"),
            M("RestoreSnapshot", returns="bool",
              params=[P("snapshot_id", "const std::string&"), P("policy", "ConflictPolicy", "ConflictPolicy::Abort")],
              doc="Restore a snapshot to the working tree"),
            M("DiffSnapshot", returns="std::string",
              params=[P("snapshot_id", "const std::string&")],
              doc="Generate a unified diff for a snapshot"),
            M("ListSnapshots", returns="std::vector<SnapshotManifest>",
              params=[P("agent_id", "const std::string&", "\"\"")],
              doc="List all snapshots, optionally filtered by agent"),
            M("GetSnapshot", returns="std::optional<SnapshotManifest>",
              params=[P("id", "const std::string&")],
              doc="Get a snapshot by ID"),
            M("DeleteSnapshot", returns="bool",
              params=[P("id", "const std::string&")],
              doc="Delete a snapshot and decrement refcounts"),
            M("RunPerformanceExperiment", returns="SnapshotManifest",
              params=[P("name", "const std::string&"), P("agent_id", "const std::string&"), P("task_id", "const std::string&"), P("build_command", "const std::string&"), P("test_command", "const std::string&"), P("benchmark_command", "const std::string&"), P("acceptance_threshold", "double")],
              doc="Run a performance experiment: snapshot, build, test, benchmark, restore on regression"),
            M("GetGitState", returns="std::string",
              params=[],
              doc="Get current git commit, branch, and dirty state as JSON"),
            M("VerifyIntegrity", returns="bool",
              params=[P("snapshot_id", "const std::string&")],
              doc="Verify snapshot integrity via SHA-256"),
        ],
    ),
    Subsystem(
        name="SnapshotCLI",
        area="snapshot",
        kind="class",
        doc="Command-line interface for the snapshot engine.\n\n"
            "Provides: create, list, diff, restore, delete, optimize, gc, verify, git-state.",
        headers=["core/kmath.hpp", ref("snapshot", "SnapshotEngine"), ref("snapshot", "SnapshotConfig")],
        methods=[
            M("Run", returns="int",
              params=[P("argc", "int"), P("argv", "char**")],
              doc="Run the CLI with argc/argv"),
            M("Run", returns="int",
              params=[P("args", "const std::vector<std::string>&")],
              doc="Run the CLI with a string vector"),
        ],
    ),
]

SUPPORT = [
    Subsystem(
        name="AudioEngine",
        area="audio",
        kind="class",
        doc="Engine RPM synthesis, tyre slip, boost, wind, impacts, the railgun\n"
            "crack, distant explosions, environment reverb and dynamic music intensity.",
        headers=["core/kmath.hpp"],
        methods=[
            M("Initialize", params=[P("sample_rate", "uint32_t")], returns="bool",
              doc="Open the output device"),
            M("Update", params=[P("delta", "float"), P("listeners", "const std::vector<uint32_t>&")],
              doc="Advance mixing and parameter automation"),
            M("PlayOneShot", params=[P("asset", "const std::string&"), P("position", "const Vec3&")],
              returns="uint32_t", doc="Fire a one-shot and return its handle"),
            M("SetMusicIntensity", params=[P("intensity", "float")], doc="Drive the music layer mix"),
        ],
    ),
    Subsystem(
        name="HudModel",
        area="ui",
        kind="struct",
        doc="The state the HUD renders from.\n\n"
            "Derived directly from the concept sheet: LAP n/3, POS n/100, shield and\n"
            "health, railgun ammunition, speedometer with gear, kill feed, minimap\n"
            "legend entries, and hackup state.",
        header_only=True,
        fields=[
            F("lap", "uint32_t", "1", "Current lap"),
            F("total_laps", "uint32_t", "3", "Total laps"),
            F("position", "uint32_t", "1", "Race position"),
            F("total_racers", "uint32_t", "100", "Racer count"),
            F("shield", "float", "100.0f", "Shield value"),
            F("health", "float", "100.0f", "Health value"),
            F("railgun_ammo", "uint32_t", "0", "Railgun charges"),
            F("railgun_reserve", "uint32_t", "0", "Reserve charges"),
            F("speed_kph", "float", "0.0f", "Speedometer reading"),
            F("gear", "uint32_t", "1", "Displayed gear"),
            F("kill_feed", "std::vector<std::string>", "{}", "Recent eliminations"),
            F("hackups", "std::vector<std::string>", "{}", "Active hackups"),
            F("minimap_markers", "std::vector<uint32_t>", "{}", "Minimap marker ids"),
        ],
    ),
    Subsystem(
        name="ReplayRecorder",
        area="replay",
        kind="class",
        doc="Records inputs and events rather than video, so an entire race can be\n"
            "replayed from arbitrary cameras.",
        headers=["core/kmath.hpp", "track/track_data.h"],
        methods=[
            M("Start", params=[P("world_seed", "uint64_t")], doc="Begin recording a race"),
            M("RecordInput", params=[P("kart_id", "uint32_t"), P("frame", "uint32_t"),
                                     P("input", "const KartState::InputState&")],
              doc="Record one kart's input for a frame"),
            M("RecordEvent", params=[P("kind", "const std::string&"), P("payload", "const std::string&")],
              doc="Record a discrete event such as a kill or a hackup pickup"),
            M("Stop", returns="std::string", doc="Stop recording and return the replay blob"),
        ],
    ),
    Subsystem(
        name="NetworkSession",
        area="net",
        kind="class",
        doc="Authoritative race server: input replication, prediction and\n"
            "reconciliation, interpolation, lag compensation, reconnect and\n"
            "spectator support.",
        headers=["core/kmath.hpp", "track/track_data.h"],
        methods=[
            M("Connect", params=[P("address", "const std::string&"), P("port", "uint16_t")],
              returns="bool", doc="Connect to the race server"),
            M("SendInput", params=[P("kart_id", "uint32_t"), P("input", "const KartState::InputState&")],
              doc="Send local input to the server"),
            M("Poll", params=[P("delta", "float")], doc="Receive and apply remote state"),
            M("Resimulate", params=[P("kart_id", "uint32_t"), P("from_frame", "uint32_t")],
              doc="Reconcile a predicted kart against the authoritative state"),
        ],
    ),
]


# ---------------------------------------------------------------------------
# Assemble the full list
# ---------------------------------------------------------------------------

SUBSYSTEMS: list[Subsystem] = []
SUBSYSTEMS += _HACKUPS
SUBSYSTEMS += PILOT
SUBSYSTEMS += MECHS
SUBSYSTEMS += CYBER
SUBSYSTEMS += PROCWEAPONS
SUBSYSTEMS += WORLDGEN
SUBSYSTEMS += WARFARE
SUBSYSTEMS += SUPPORT
SUBSYSTEMS += SNAPSHOT
