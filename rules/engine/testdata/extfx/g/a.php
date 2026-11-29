<?php
// EXTR_SKIP inside an immediately called closure: the path comes in through use, so the extract cannot replace it
// expected: k (EXTR_SKIP) not reported, o (no flag) reported, s (EXTR_SKIP, path a parameter of the closure) not reported
add_shortcode('x', 'x_sc');
function x_sc($atts) { x_k('/safe/a.php', $atts); x_o('/safe/a.php', $atts); x_s('/safe/a.php', $atts); }
function x_k($filepath, array $atts) {
    ( function( $atts ) use ( $filepath ) {
        extract( $atts, EXTR_SKIP );
        require_once $filepath;
    } )( $atts );
}
function x_o($filepath, array $atts) {
    ( function( $atts ) use ( $filepath ) {
        extract( $atts );
        require_once $filepath;
    } )( $atts );
}
function x_s($filepath, array $atts) {
    ( function( $atts, $filepath ) {
        extract( $atts, EXTR_SKIP );
        require_once $filepath;
    } )( $atts, $filepath );
}
