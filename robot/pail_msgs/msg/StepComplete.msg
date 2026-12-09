# The robot's own "done" for the active step (0.2.8). The ROS 2 gate subscribes to /pail/step_complete.
# A report ends the step only when the skill registry's complete.signal for the step's skill is
# robot_report or robot_report+evidence, token_id names the token of the active step (the gate publishes it
# on /pail/permit), and skill is that token's skill. Anything else is ignored and logged.

builtin_interfaces/Time stamp
string skill
string token_id
