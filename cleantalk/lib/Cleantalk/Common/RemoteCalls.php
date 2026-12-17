<?php

namespace Cleantalk\Common;

use Cleantalk\Common\Variables\Get;
use Cleantalk\Common\Helper;

abstract class RemoteCalls
{

    const COOLDOWN = 10;

    /**
     * @var bool
     */
    private $rc_running;

    /**
     * @var string
     */
    protected $api_key;

    protected $default_rc = [
        'close_renew_banner' => [
            'last_call' => 0,
            'cooldown' => self::COOLDOWN,
        ],
        'sfw_update' => [
            'last_call' => 0,
            'cooldown' => self::COOLDOWN,
        ],
        'sfw_send_logs' => [
            'last_call' => 0,
            'cooldown' => self::COOLDOWN,
        ],
        'sfw_update__write_base' => [
            'last_call' => 0,
            'cooldown' => 0,
        ],
    ];

    /**
     * @var array
     */
    private $available_rc_actions;

    public function __construct( $api_key )
    {
        $this->api_key = $api_key;
        $this->available_rc_actions = $this->getAvailableRcActions();
    }

    /**
	 * Checking if the current request is the Remote Call
	 *
	 * @return bool
	 */
	public static function check()
    {
        if (Get::get('spbc_remote_call_action')) {
            return Get::get( 'spbc_remote_call_token' )
            ? self::checkWithToken()
            : false;
        }
        return false;
	}

    public static function checkWithToken()
    {
        return in_array(Get::get('plugin_name'), array('antispam', 'anti-spam', 'apbct'));
    }

    /**
     * Execute corresponding method of RemoteCalls if exists
     *
     * @return void|string
     */
    public function perform()
    {
        $action = Get::get( 'spbc_remote_call_action' );
        $token  = Get::get( 'spbc_remote_call_token' );

        if(
            ! is_string( $action ) ||
            ! is_string( $token ) ||
            ! is_string( $this->api_key ) ||
            $this->api_key === '' ||
            ! hash_equals( md5( $this->api_key ), strtolower( $token ) )
        ){
            die( 'FAIL ' . json_encode( array( 'error' => 'WRONG_TOKEN' ) ) );
        }

        $action = strtolower( $action );
        $actions = $this->available_rc_actions;

        if( count( $actions ) !== 0 && array_key_exists( $action, $actions ) ){

            $cooldown = isset( $actions[$action]['cooldown'] ) ? $actions[$action]['cooldown'] : self::COOLDOWN;

            // Return OK for test remote calls
            if ( Get::get( 'test' ) ) {
                die('OK');
            }

            if( time() - $actions[ $action ]['last_call'] >= $cooldown ){

                $actions[$action]['last_call'] = time();

                $this->setLastCall( $action );

                // Flag to let plugin know that Remote Call is running.
                $this->rc_running = true;

                $action_method = 'action__' . $action;

                if( method_exists( static::class, $action_method ) ){

                    // Delay before perform action;
                    $delay = Get::get('delay');
                    if ( $delay ) {
                        $delay = is_scalar($delay) && $delay > 0 ? (int)$delay : 0;
                        $delay = min( 3, $delay);
                        if ( $delay > 0 ) {
                            sleep( $delay );
                        }
                    }
                    $action_result = static::$action_method();

                    $response = empty( $action_result['error'] )
                        ? 'OK'
                        : 'FAIL ' . json_encode( array( 'error' => $action_result['error'] ) );

                    if( ! Get::get( 'continue_execution' ) ){

                        die( $response );

                    }

                    return $response;

                }else
                    $out = 'FAIL '.json_encode(array('error' => 'UNKNOWN_ACTION_METHOD'));
            }else
                $out = 'FAIL '.json_encode(array('error' => 'TOO_MANY_ATTEMPTS'));
        }else
            $out = 'FAIL '.json_encode(array('error' => 'UNKNOWN_ACTION'));

        die( $out );
    }

    /**
     * Get available remote calls from the storage.
     *
     * @return array
     */
    abstract protected function getAvailableRcActions();

    /**
     * Set last call timestamp and save it to the storage.
     *
     * @param string $action
     * @return bool
     */
    abstract protected function setLastCall( $action );

}
